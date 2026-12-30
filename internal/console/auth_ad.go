package console

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP requires HMAC-SHA1 for standard authenticator app compatibility
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"tier2-support/internal/config"
)

const totpEncryptedPrefix = "enc:v1:"

// authRateLimiter enforces per-key sliding-window limits and temporary lockouts against brute force.
type authRateLimiter struct {
	mu       sync.Mutex
	maxFails int
	window   time.Duration
	lockFor  time.Duration
	entries  map[string]*rateLimitEntry
}

type rateLimitEntry struct {
	fails       []time.Time
	lockedUntil time.Time
}

func newAuthRateLimiter(maxFails int, window, lockFor time.Duration) *authRateLimiter {
	return &authRateLimiter{
		maxFails: maxFails,
		window:   window,
		lockFor:  lockFor,
		entries:  make(map[string]*rateLimitEntry),
	}
}

func (rl *authRateLimiter) isLocked(key string, now time.Time) bool {
	if rl == nil || key == "" {
		return false
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	ent, ok := rl.entries[key]
	if !ok {
		return false
	}
	if !ent.lockedUntil.IsZero() && now.Before(ent.lockedUntil) {
		return true
	}
	if !ent.lockedUntil.IsZero() && !now.Before(ent.lockedUntil) {
		delete(rl.entries, key)
	}
	return false
}

func (rl *authRateLimiter) recordFailure(key string, now time.Time) bool {
	if rl == nil || key == "" {
		return false
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	// Bound memory growth under distributed sprays.
	if len(rl.entries) > 8192 {
		cutoff := now.Add(-rl.window)
		for k, e := range rl.entries {
			if (e.lockedUntil.IsZero() || now.After(e.lockedUntil)) && (len(e.fails) == 0 || e.fails[len(e.fails)-1].Before(cutoff)) {
				delete(rl.entries, k)
			}
		}
	}
	ent := rl.entries[key]
	if ent == nil {
		ent = &rateLimitEntry{}
		rl.entries[key] = ent
	}
	cutoff := now.Add(-rl.window)
	kept := ent.fails[:0]
	for _, ts := range ent.fails {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	ent.fails = append(kept, now)
	if len(ent.fails) >= rl.maxFails {
		ent.lockedUntil = now.Add(rl.lockFor)
		ent.fails = nil
		return true
	}
	return false
}

func (rl *authRateLimiter) reset(key string) {
	if rl == nil || key == "" {
		return
	}
	rl.mu.Lock()
	delete(rl.entries, key)
	rl.mu.Unlock()
}

// CanonicalLDAPClient is optionally implemented by LDAPClient implementations that return
// the canonical directory sAMAccountName alongside displayName and groups.
type CanonicalLDAPClient interface {
	AuthenticateCanonical(ctx context.Context, username, password string) (canonicalUser, displayName string, groups []string, err error)
}

// LDAPClient abstracts AD LDAPS directory queries for production and unit tests.
type LDAPClient interface {
	AuthenticateAndResolveGroups(ctx context.Context, username, password string) (displayName string, groups []string, err error)
}

// ADAuthenticator performs LDAPS bind authentication, transitive group lookup, and TOTP step-up MFA.
type ADAuthenticator struct {
	cfg         config.ADConfig
	authCfg     config.AuthConfig
	rbac        *RBACResolver
	sessions    *SessionManager
	store       *Store
	client      LDAPClient
	totpKey     [32]byte
	loginLimits *authRateLimiter
	totpLimits  *authRateLimiter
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
	a := &ADAuthenticator{
		cfg:         authCfg.AD,
		authCfg:     authCfg,
		rbac:        rbac,
		sessions:    sessions,
		store:       store,
		client:      client,
		loginLimits: newAuthRateLimiter(10, 5*time.Minute, 5*time.Minute),
		totpLimits:  newAuthRateLimiter(5, 5*time.Minute, 5*time.Minute),
	}
	if sessions != nil && len(sessions.secret) > 0 {
		h := sha256.New()
		h.Write([]byte("tier2-totp-secret-v1:"))
		h.Write(sessions.secret)
		copy(a.totpKey[:], h.Sum(nil))
	} else {
		_, _ = rand.Read(a.totpKey[:])
	}
	return a, nil
}

func (a *ADAuthenticator) encryptTOTPSecret(username, secretB32 string) (string, error) {
	block, err := aes.NewCipher(a.totpKey[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	aad := []byte(strings.ToLower(strings.TrimSpace(username)))
	ct := gcm.Seal(nonce, nonce, []byte(secretB32), aad)
	return totpEncryptedPrefix + base64.RawStdEncoding.EncodeToString(ct), nil
}

func (a *ADAuthenticator) decryptTOTPSecret(username, stored string) (string, error) {
	if !strings.HasPrefix(stored, totpEncryptedPrefix) {
		// Legacy plaintext seed: still readable; re-encrypted on next update.
		return stored, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(stored, totpEncryptedPrefix))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(a.totpKey[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("truncated encrypted TOTP secret")
	}
	nonce := raw[:gcm.NonceSize()]
	ct := raw[gcm.NonceSize():]
	aad := []byte(strings.ToLower(strings.TrimSpace(username)))
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return "", err
	}
	defer clear(pt)
	return string(pt), nil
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
	canonicalUser := strings.ToLower(req.Username)
	ipKey := "ip:" + clientIPFromRequest(r)
	userKey := "user:" + canonicalUser
	now := time.Now().UTC()
	if a.loginLimits.isLocked(ipKey, now) || a.loginLimits.isLocked(userKey, now) {
		writeJSONError(w, http.StatusTooManyRequests, "ERR_RATE_LIMITED", "too many failed login attempts; try again later")
		return
	}

	var displayName string
	var groups []string
	var err error
	if cc, ok := a.client.(CanonicalLDAPClient); ok {
		var sam string
		sam, displayName, groups, err = cc.AuthenticateCanonical(r.Context(), req.Username, req.Password)
		if err == nil && strings.TrimSpace(sam) != "" {
			canonicalUser = strings.ToLower(strings.TrimSpace(sam))
			userKey = "user:" + canonicalUser
		}
	} else {
		displayName, groups, err = a.client.AuthenticateAndResolveGroups(r.Context(), req.Username, req.Password)
	}
	req.Password = ""
	if err != nil {
		a.loginLimits.recordFailure(ipKey, now)
		a.loginLimits.recordFailure(userKey, now)
		_, _ = a.store.AppendAudit(r.Context(), canonicalUser, "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider":  "ad",
			"reason":    "invalid_credentials",
			"client_ip": clientIPFromRequest(r),
		})
		writeJSONError(w, http.StatusUnauthorized, "ERR_AD_CREDENTIALS", "invalid directory credentials")
		return
	}

	role, err := a.rbac.Resolve(groups, nil)
	if err != nil {
		a.loginLimits.recordFailure(ipKey, now)
		_, _ = a.store.AppendAudit(r.Context(), canonicalUser, "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider": "ad",
			"reason":   "rbac_unmatched",
		})
		writeJSONError(w, http.StatusForbidden, "ERR_AUTH_DENIED", "no matching Tier2 Support RBAC group")
		return
	}

	if a.authCfg.RequireMFA && a.cfg.RequireTOTPStepUp {
		totpKey := "totp:" + canonicalUser
		if a.totpLimits.isLocked(totpKey, now) || a.totpLimits.isLocked(ipKey, now) {
			writeJSONError(w, http.StatusTooManyRequests, "ERR_RATE_LIMITED", "too many failed TOTP attempts; try again later")
			return
		}
		enrollmentURI, verified, err := a.verifyOrEnrollTOTP(r.Context(), canonicalUser, req.TOTPCode)
		if err != nil {
			if errors.Is(err, errTOTPEnrollmentApprovalRequired) {
				_, _ = a.store.AppendAudit(r.Context(), canonicalUser, role, "AUTH_FAIL", "", "", map[string]string{
					"provider": "ad",
					"reason":   "totp_enrollment_not_provisioned",
				})
				writeJSONError(w, http.StatusForbidden, "ERR_TOTP_ENROLLMENT_REQUIRED", "TOTP enrollment must be provisioned by an administrator")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "ERR_TOTP_ERROR", "failed to process TOTP step-up")
			return
		}
		if !verified {
			if enrollmentURI != "" {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"error":          "TOTP_ENROLL_REQUIRED",
					"totp_required":  true,
					"enrollment_uri": enrollmentURI,
					"message":        "Scan the TOTP URI and submit the 6-digit code to complete login.",
				})
				return
			}
			if strings.TrimSpace(req.TOTPCode) != "" {
				locked := a.totpLimits.recordFailure(totpKey, now)
				a.totpLimits.recordFailure(ipKey, now)
				_, _ = a.store.AppendAudit(r.Context(), canonicalUser, role, "AUTH_FAIL", "", "", map[string]any{
					"provider":  "ad",
					"reason":    "invalid_totp_code",
					"locked":    locked,
					"client_ip": clientIPFromRequest(r),
				})
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":         "TOTP_REQUIRED",
				"totp_required": true,
				"message":       "Enter your 6-digit TOTP authenticator code.",
			})
			return
		}
		a.totpLimits.reset(totpKey)
	}
	a.loginLimits.reset(ipKey)
	a.loginLimits.reset(userKey)

	if displayName == "" {
		displayName = canonicalUser
	}
	ident, err := a.sessions.IssueCookie(r.Context(), w, r, Identity{
		Subject:  canonicalUser,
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

var errTOTPEnrollmentApprovalRequired = errors.New("TOTP enrollment must be provisioned by an administrator")

// AdminEnrollTOTP provisions or resets an unconfirmed encrypted TOTP secret for username and returns its otpauth URI.
func (a *ADAuthenticator) AdminEnrollTOTP(ctx context.Context, username string) (string, error) {
	if a == nil || a.store == nil {
		return "", errors.New("TOTP store unavailable")
	}
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" {
		return "", errors.New("username is required")
	}
	plainSecret, genErr := generateTOTPSecret()
	if genErr != nil {
		return "", genErr
	}
	encSecret, encErr := a.encryptTOTPSecret(username, plainSecret)
	if encErr != nil {
		return "", encErr
	}
	if _, err := a.store.db.ExecContext(ctx, `
		INSERT INTO user_totp (username, secret_b32, confirmed, last_used_step)
		VALUES (?, ?, 0, 0)
		ON CONFLICT(username) DO UPDATE SET secret_b32 = excluded.secret_b32, confirmed = 0, last_used_step = 0`,
		username, encSecret,
	); err != nil {
		return "", err
	}
	return fmt.Sprintf("otpauth://totp/Tier2Support:%s?secret=%s&issuer=Tier2Support", url.PathEscape(username), plainSecret), nil
}

func (a *ADAuthenticator) verifyOrEnrollTOTP(ctx context.Context, username, code string) (enrollmentURI string, ok bool, err error) {
	username = strings.ToLower(strings.TrimSpace(username))
	var storedSecret string
	var confirmed int
	var lastUsedStep int64
	err = a.store.db.QueryRowContext(ctx,
		"SELECT secret_b32, confirmed, COALESCE(last_used_step, 0) FROM user_totp WHERE LOWER(username) = LOWER(?)",
		username,
	).Scan(&storedSecret, &confirmed, &lastUsedStep)
	if errors.Is(err, sql.ErrNoRows) {
		if !a.cfg.AllowSelfEnrollTOTP {
			return "", false, errTOTPEnrollmentApprovalRequired
		}
		uri, genErr := a.AdminEnrollTOTP(ctx, username)
		if genErr != nil {
			return "", false, genErr
		}
		return uri, false, nil
	}
	if err != nil {
		return "", false, err
	}

	secret, err := a.decryptTOTPSecret(username, storedSecret)
	if err != nil {
		return "", false, err
	}
	// Transparently upgrade legacy plaintext rows to AES-256-GCM at rest.
	if !strings.HasPrefix(storedSecret, totpEncryptedPrefix) {
		if enc, encErr := a.encryptTOTPSecret(username, secret); encErr == nil {
			_, _ = a.store.db.ExecContext(ctx, "UPDATE user_totp SET secret_b32 = ? WHERE LOWER(username) = LOWER(?)", enc, username)
		}
	}

	code = strings.TrimSpace(code)
	if code == "" {
		if confirmed == 0 {
			uri := fmt.Sprintf("otpauth://totp/Tier2Support:%s?secret=%s&issuer=Tier2Support", url.PathEscape(username), secret)
			return uri, false, nil
		}
		return "", false, nil
	}

	step, valid := verifyTOTPCodeStep(secret, code, time.Now().UTC())
	if !valid || step <= lastUsedStep {
		if confirmed == 0 {
			uri := fmt.Sprintf("otpauth://totp/Tier2Support:%s?secret=%s&issuer=Tier2Support", url.PathEscape(username), secret)
			return uri, false, nil
		}
		return "", false, nil
	}

	res, err := a.store.db.ExecContext(ctx,
		"UPDATE user_totp SET confirmed = 1, last_used_step = ? WHERE LOWER(username) = LOWER(?) AND COALESCE(last_used_step, 0) < ?",
		step, username, step,
	)
	if err != nil {
		return "", false, err
	}
	if aff, _ := res.RowsAffected(); aff != 1 {
		return "", false, nil
	}
	return "", true, nil
}

// verifyStepUpTOTP checks a confirmed AD TOTP code for privileged operations (fail-closed, replay-protected, rate-limited).
func (a *ADAuthenticator) verifyStepUpTOTP(ctx context.Context, id *Identity, code string) (status int, errCode, msg string, ok bool) {
	if a == nil || a.store == nil || id == nil {
		return http.StatusServiceUnavailable, "ERR_TOTP_UNAVAILABLE", "TOTP verifier unavailable", false
	}
	username := strings.ToLower(strings.TrimSpace(id.Subject))
	var storedSecret string
	var confirmed int
	err := a.store.db.QueryRowContext(ctx,
		"SELECT secret_b32, confirmed FROM user_totp WHERE LOWER(username) = LOWER(?)",
		username,
	).Scan(&storedSecret, &confirmed)
	if errors.Is(err, sql.ErrNoRows) {
		if a.authCfg.RequireMFA && a.cfg.RequireTOTPStepUp {
			return http.StatusForbidden, "ERR_TOTP_REQUIRED", "TOTP enrollment is required for this elevated operation", false
		}
		return 0, "", "", true
	}
	if err != nil {
		// Fail closed on any DB error.
		return http.StatusServiceUnavailable, "ERR_TOTP_ERROR", "failed verifying TOTP step-up", false
	}
	if confirmed == 0 {
		if a.authCfg.RequireMFA && a.cfg.RequireTOTPStepUp {
			return http.StatusForbidden, "ERR_TOTP_REQUIRED", "TOTP enrollment must be confirmed for this elevated operation", false
		}
		return 0, "", "", true
	}

	now := time.Now().UTC()
	rlKey := "stepup:" + username
	if a.totpLimits.isLocked(rlKey, now) {
		return http.StatusTooManyRequests, "ERR_RATE_LIMITED", "too many failed TOTP step-up attempts; try again later", false
	}

	code = strings.TrimSpace(code)
	if code == "" {
		return http.StatusForbidden, "ERR_STEPUP_TOTP_REQUIRED", "TOTP step-up code is required for this elevated operation", false
	}

	secret, decErr := a.decryptTOTPSecret(username, storedSecret)
	if decErr != nil {
		return http.StatusServiceUnavailable, "ERR_TOTP_ERROR", "failed decrypting TOTP secret", false
	}
	step, valid := verifyTOTPCodeStep(secret, code, now)
	if !valid {
		locked := a.totpLimits.recordFailure(rlKey, now)
		_, _ = a.store.AppendAudit(ctx, id.Subject, id.Role, "AUTH_FAIL", "", "", map[string]any{
			"provider": "ad",
			"reason":   "invalid_stepup_totp",
			"locked":   locked,
		})
		return http.StatusForbidden, "ERR_INVALID_TOTP", "invalid TOTP step-up code", false
	}
	res, err := a.store.db.ExecContext(ctx,
		"UPDATE user_totp SET last_used_step = ? WHERE LOWER(username) = LOWER(?) AND COALESCE(last_used_step, 0) < ?",
		step, username, step,
	)
	if err != nil {
		return http.StatusServiceUnavailable, "ERR_TOTP_ERROR", "failed recording TOTP step-up", false
	}
	if aff, _ := res.RowsAffected(); aff != 1 {
		a.totpLimits.recordFailure(rlKey, now)
		return http.StatusForbidden, "ERR_INVALID_TOTP", "TOTP code already used; wait for the next code", false
	}
	a.totpLimits.reset(rlKey)
	return 0, "", "", true
}

// verifyStepUpTOTP validates an operator's confirmed TOTP enrollment for privileged operations.
// Delegates to ADAuthenticator when configured; otherwise performs the same replay-protected DB check.
func (s *Server) verifyStepUpTOTP(ctx context.Context, id *Identity, code string) (status int, errCode, msg string, ok bool) {
	if id == nil {
		return http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required", false
	}
	if s.ad != nil {
		return s.ad.verifyStepUpTOTP(ctx, id, code)
	}
	if s.store == nil || s.store.db == nil {
		return 0, "", "", true
	}
	username := strings.ToLower(strings.TrimSpace(id.Subject))
	var secret string
	var confirmed int
	err := s.store.db.QueryRowContext(ctx,
		"SELECT secret_b32, confirmed FROM user_totp WHERE LOWER(username) = LOWER(?)",
		username,
	).Scan(&secret, &confirmed)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && confirmed == 0) {
		if s.cfg != nil && s.cfg.Auth.RequireMFA && s.cfg.Auth.AD.RequireTOTPStepUp {
			return http.StatusForbidden, "ERR_TOTP_REQUIRED", "TOTP enrollment is required for this elevated operation", false
		}
		return 0, "", "", true
	}
	if err != nil {
		return http.StatusServiceUnavailable, "ERR_TOTP_ERROR", "failed verifying TOTP step-up", false
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return http.StatusForbidden, "ERR_STEPUP_TOTP_REQUIRED", "step-up TOTP verification code is required", false
	}
	now := time.Now().UTC()
	step, valid := verifyTOTPCodeStep(secret, code, now)
	if !valid {
		return http.StatusForbidden, "ERR_INVALID_TOTP", "invalid TOTP step-up verification code", false
	}
	res, uErr := s.store.db.ExecContext(ctx,
		"UPDATE user_totp SET last_used_step = ? WHERE LOWER(username) = LOWER(?) AND COALESCE(last_used_step, 0) < ?",
		step, username, step,
	)
	if uErr != nil {
		return http.StatusServiceUnavailable, "ERR_TOTP_ERROR", "failed recording TOTP step-up", false
	}
	if aff, _ := res.RowsAffected(); aff != 1 {
		return http.StatusForbidden, "ERR_INVALID_TOTP", "TOTP code already used; wait for the next code", false
	}
	return 0, "", "", true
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
	_, ok := verifyTOTPCodeStep(secretB32, code, now)
	return ok
}

func verifyTOTPCodeStep(secretB32, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		t := now.Add(offset)
		expected, err := ComputeTOTPCode(secretB32, t)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return t.UTC().Unix() / 30, true
		}
	}
	return 0, false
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
	_, displayName, groups, err := c.AuthenticateCanonical(ctx, username, password)
	return displayName, groups, err
}

func (c *ldapsClient) AuthenticateCanonical(ctx context.Context, username, password string) (string, string, []string, error) {
	conn, err := ldap.DialURL(c.cfg.URL, ldap.DialWithTLSConfig(c.tlsConfig))
	if err != nil {
		return "", "", nil, fmt.Errorf("dialing LDAPS: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		conn.SetTimeout(time.Until(deadline))
	} else {
		conn.SetTimeout(10 * time.Second)
	}

	if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		return "", "", nil, fmt.Errorf("service bind failed: %w", err)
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
		[]string{"distinguishedName", "displayName", "memberOf", "cn", "sAMAccountName"},
		nil,
	)
	res, err := conn.Search(sr)
	if err != nil || len(res.Entries) != 1 {
		return "", "", nil, errors.New("user not found")
	}
	entry := res.Entries[0]
	userDN := entry.DN
	canonicalSAM := strings.ToLower(strings.TrimSpace(entry.GetAttributeValue("sAMAccountName")))
	if canonicalSAM == "" {
		canonicalSAM = strings.ToLower(strings.TrimSpace(username))
	}
	displayName := entry.GetAttributeValue("displayName")
	if displayName == "" {
		displayName = entry.GetAttributeValue("cn")
	}

	// Verify user credentials via direct user bind.
	if err := conn.Bind(userDN, password); err != nil {
		return "", "", nil, errors.New("invalid password")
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

	return canonicalSAM, displayName, normalizeGroupSet(groups), nil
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
