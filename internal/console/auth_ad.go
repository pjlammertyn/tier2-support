package console

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP requires HMAC-SHA1 for standard authenticator app compatibility
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"tier2-support/internal/config"
)

// LDAPClient abstracts AD LDAPS directory queries for production and unit tests.
type LDAPClient interface {
	AuthenticateAndResolveGroups(ctx context.Context, username, password string) (displayName string, groups []string, err error)
}

// ADAuthenticator performs LDAPS bind authentication, transitive group lookup, and TOTP step-up MFA.
type ADAuthenticator struct {
	cfg      config.ADConfig
	authCfg  config.AuthConfig
	rbac     *RBACResolver
	sessions *SessionManager
	store    *Store
	client   LDAPClient
}

// NewADAuthenticator creates an ADAuthenticator enforcing LDAPS TLS 1.2+ transport.
func NewADAuthenticator(authCfg config.AuthConfig, rbac *RBACResolver, sessions *SessionManager, store *Store) (*ADAuthenticator, error) {
	var client LDAPClient
	if authCfg.AD.Enabled && authCfg.AD.URL != "" {
		c, err := newLDAPSClient(authCfg.AD)
		if err != nil {
			return nil, err
		}
		client = c
	}
	return &ADAuthenticator{
		cfg:      authCfg.AD,
		authCfg:  authCfg,
		rbac:     rbac,
		sessions: sessions,
		store:    store,
		client:   client,
	}, nil
}

type adLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code,omitempty"`
}

// HandleLogin processes POST /auth/ad/login with LDAPS bind + RBAC + optional TOTP step-up.
func (a *ADAuthenticator) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if !a.cfg.Enabled || a.client == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_AD_DISABLED", "Active Directory authentication is disabled")
		return
	}
	var req adLoginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON request")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeJSONError(w, http.StatusBadRequest, "ERR_MISSING_CREDENTIALS", "username and password are required")
		return
	}

	displayName, groups, err := a.client.AuthenticateAndResolveGroups(r.Context(), req.Username, req.Password)
	if err != nil {
		_, _ = a.store.AppendAudit(r.Context(), req.Username, "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider": "ad",
			"reason":   "invalid_credentials",
		})
		writeJSONError(w, http.StatusUnauthorized, "ERR_AD_CREDENTIALS", "invalid directory credentials")
		return
	}

	role, err := a.rbac.Resolve(groups, nil)
	if err != nil {
		_, _ = a.store.AppendAudit(r.Context(), req.Username, "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider": "ad",
			"reason":   "rbac_unmatched",
		})
		writeJSONError(w, http.StatusForbidden, "ERR_AUTH_DENIED", "no matching Tier2 Support RBAC group")
		return
	}

	if a.authCfg.RequireMFA && a.cfg.RequireTOTPStepUp {
		enrollmentURI, verified, err := a.verifyOrEnrollTOTP(r.Context(), req.Username, req.TOTPCode)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "ERR_TOTP_ERROR", "failed to process TOTP step-up")
			return
		}
		if !verified {
			if enrollmentURI != "" {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"error":            "TOTP_ENROLL_REQUIRED",
					"totp_required":    true,
					"enrollment_uri":   enrollmentURI,
					"message":          "Scan the TOTP URI and submit the 6-digit code to complete login.",
				})
				return
			}
			if req.TOTPCode != "" {
				_, _ = a.store.AppendAudit(r.Context(), req.Username, role, "AUTH_FAIL", "", "", map[string]string{
					"provider": "ad",
					"reason":   "invalid_totp_code",
				})
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":         "TOTP_REQUIRED",
				"totp_required": true,
				"message":       "Enter your 6-digit TOTP authenticator code.",
			})
			return
		}
	}

	if displayName == "" {
		displayName = req.Username
	}
	ident, err := a.sessions.IssueCookie(r.Context(), w, r, Identity{
		Subject:  req.Username,
		Name:     displayName,
		Role:     role,
		Provider: "ad",
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_SESSION_ISSUE", "failed to create session")
		return
	}
	_, _ = a.store.AppendAudit(r.Context(), ident.Subject, ident.Role, "AUTH_LOGIN", "", "", map[string]string{
		"provider": "ad",
	})
	writeJSON(w, http.StatusOK, ident)
}

func (a *ADAuthenticator) verifyOrEnrollTOTP(ctx context.Context, username, code string) (enrollmentURI string, ok bool, err error) {
	var secret string
	var confirmed int
	err = a.store.db.QueryRowContext(ctx, "SELECT secret_b32, confirmed FROM user_totp WHERE username = ?", username).Scan(&secret, &confirmed)
	if errors.Is(err, sql.ErrNoRows) {
		secret, err = generateTOTPSecret()
		if err != nil {
			return "", false, err
		}
		if _, err := a.store.db.ExecContext(ctx, "INSERT INTO user_totp (username, secret_b32, confirmed) VALUES (?, ?, 0)", username, secret); err != nil {
			return "", false, err
		}
		uri := fmt.Sprintf("otpauth://totp/Tier2Support:%s?secret=%s&issuer=Tier2Support", url.PathEscape(username), secret)
		return uri, false, nil
	}
	if err != nil {
		return "", false, err
	}

	code = strings.TrimSpace(code)
	if code == "" {
		if confirmed == 0 {
			uri := fmt.Sprintf("otpauth://totp/Tier2Support:%s?secret=%s&issuer=Tier2Support", url.PathEscape(username), secret)
			return uri, false, nil
		}
		return "", false, nil
	}

	if !VerifyTOTPCode(secret, code, time.Now().UTC()) {
		if confirmed == 0 {
			uri := fmt.Sprintf("otpauth://totp/Tier2Support:%s?secret=%s&issuer=Tier2Support", url.PathEscape(username), secret)
			return uri, false, nil
		}
		return "", false, nil
	}

	if confirmed == 0 {
		_, _ = a.store.db.ExecContext(ctx, "UPDATE user_totp SET confirmed = 1 WHERE username = ?", username)
	}
	return "", true, nil
}

func generateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

// ComputeTOTPCode calculates an RFC 6238 6-digit TOTP token for secretB32 at timestamp t.
func ComputeTOTPCode(secretB32 string, t time.Time) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secretB32)))
	if err != nil {
		return "", err
	}
	counter := uint64(t.UTC().Unix() / 30)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	codeInt := (int(sum[offset]&0x7f) << 24) |
		(int(sum[offset+1]&0xff) << 16) |
		(int(sum[offset+2]&0xff) << 8) |
		int(sum[offset+3]&0xff)
	return fmt.Sprintf("%06d", codeInt%1000000), nil
}

// VerifyTOTPCode verifies a 6-digit TOTP code across [-1, +1] 30-second steps in constant time.
func VerifyTOTPCode(secretB32, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		expected, err := ComputeTOTPCode(secretB32, now.Add(offset))
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

type ldapsClient struct {
	cfg       config.ADConfig
	tlsConfig *tls.Config
}

func newLDAPSClient(cfg config.ADConfig) (*ldapsClient, error) {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.URL)), "ldaps://") {
		return nil, fmt.Errorf("AD URL must use ldaps://")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACertPath != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("reading AD CA cert %q: %w", cfg.CACertPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parsing AD CA cert %q", cfg.CACertPath)
		}
		tlsCfg.RootCAs = pool
	}
	return &ldapsClient{cfg: cfg, tlsConfig: tlsCfg}, nil
}

func (c *ldapsClient) AuthenticateAndResolveGroups(ctx context.Context, username, password string) (string, []string, error) {
	conn, err := ldap.DialURL(c.cfg.URL, ldap.DialWithTLSConfig(c.tlsConfig))
	if err != nil {
		return "", nil, fmt.Errorf("dialing LDAPS: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		conn.SetTimeout(time.Until(deadline))
	} else {
		conn.SetTimeout(10 * time.Second)
	}

	if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		return "", nil, fmt.Errorf("service bind failed: %w", err)
	}

	userFilter := c.cfg.UserFilter
	if userFilter == "" {
		userFilter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=%s))"
	}
	filter := fmt.Sprintf(userFilter, ldap.EscapeFilter(username))
	sr := ldap.NewSearchRequest(
		c.cfg.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2, 10, false,
		filter,
		[]string{"distinguishedName", "displayName", "memberOf", "cn"},
		nil,
	)
	res, err := conn.Search(sr)
	if err != nil || len(res.Entries) != 1 {
		return "", nil, errors.New("user not found")
	}
	entry := res.Entries[0]
	userDN := entry.DN
	displayName := entry.GetAttributeValue("displayName")
	if displayName == "" {
		displayName = entry.GetAttributeValue("cn")
	}

	// Verify user credentials via direct user bind.
	if err := conn.Bind(userDN, password); err != nil {
		return "", nil, errors.New("invalid password")
	}

	// Re-bind as service account if nested group search is requested.
	groups := entry.GetAttributeValues("memberOf")
	if c.cfg.ResolveNestedGroups {
		if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err == nil {
			nestedFilter := fmt.Sprintf("(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=%s))", ldap.EscapeFilter(userDN))
			gsr := ldap.NewSearchRequest(
				c.cfg.BaseDN,
				ldap.ScopeWholeSubtree,
				ldap.NeverDerefAliases,
				0, 10, false,
				nestedFilter,
				[]string{"distinguishedName", "cn"},
				nil,
			)
			if gres, err := conn.Search(gsr); err == nil {
				for _, ge := range gres.Entries {
					groups = append(groups, ge.DN)
					if cn := ge.GetAttributeValue("cn"); cn != "" {
						groups = append(groups, cn)
					}
				}
			}
		}
	}

	return displayName, normalizeGroupSet(groups), nil
}

func normalizeGroupSet(groups []string) []string {
	seen := make(map[string]struct{}, len(groups)*2)
	out := make([]string, 0, len(groups)*2)
	for _, g := range groups {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if _, ok := seen[g]; !ok {
			seen[g] = struct{}{}
			out = append(out, g)
		}
		if cn := extractCN(g); cn != "" && cn != g {
			if _, ok := seen[cn]; !ok {
				seen[cn] = struct{}{}
				out = append(out, cn)
			}
		}
	}
	return out
}
