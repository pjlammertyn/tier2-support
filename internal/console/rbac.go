package console

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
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
	"tier2-support/internal/protocol"
)

const (
	RoleAdmin      = "admin"
	RoleTechnician = "technician"
	RoleAuditor    = "auditor"

	sessionCookieName = "tier2_session"
)

var ErrAccessDenied = errors.New("access denied by RBAC policy")

// Identity represents an authenticated technician, administrator, or auditor.
type Identity struct {
	SessionID string `json:"session_id,omitempty"`
	Subject   string `json:"subject"`
	Name      string `json:"name"`
	Role      string `json:"role"`
	Provider  string `json:"provider"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type identityContextKey struct{}

// WithIdentity attaches an authenticated Identity to ctx.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, identityContextKey{}, id)
}

// IdentityFromContext retrieves the authenticated Identity from ctx.
func IdentityFromContext(ctx context.Context) (*Identity, bool) {
	id, ok := ctx.Value(identityContextKey{}).(*Identity)
	return id, ok && id != nil
}

// RBACResolver resolves OIDC/AD groups and claims in strict privilege order: admin > technician > auditor.
type RBACResolver struct {
	cfg config.RBACConfig
}

// NewRBACResolver builds an RBACResolver from config.
func NewRBACResolver(cfg config.RBACConfig) *RBACResolver {
	return &RBACResolver{cfg: cfg}
}

// Resolve evaluates groups and key=value claims and returns the highest granted role.
func (r *RBACResolver) Resolve(groups []string, claims map[string][]string) (string, error) {
	if matchesAny(groups, r.cfg.AdminGroups) || matchesClaims(claims, r.cfg.AdminClaims) {
		return RoleAdmin, nil
	}
	if matchesAny(groups, r.cfg.TechnicianGroups) || matchesClaims(claims, r.cfg.TechnicianClaims) {
		return RoleTechnician, nil
	}
	if matchesAny(groups, r.cfg.AuditorGroups) || matchesClaims(claims, r.cfg.AuditorClaims) {
		return RoleAuditor, nil
	}
	return "", ErrAccessDenied
}

func matchesAny(userGroups, configured []string) bool {
	if len(configured) == 0 || len(userGroups) == 0 {
		return false
	}
	for _, target := range configured {
		tNorm := strings.TrimSpace(target)
		if tNorm == "" {
			continue
		}
		targetIsDN := strings.Contains(tNorm, "=")
		var targetDN *ldap.DN
		if targetIsDN {
			if parsed, err := ldap.ParseDN(tNorm); err == nil {
				targetDN = parsed
			}
		}
		for _, ug := range userGroups {
			ugNorm := strings.TrimSpace(ug)
			if ugNorm == "" {
				continue
			}
			if targetIsDN {
				// Require full DN equality when configured target is a DN (prevents cross-OU/domain CN spoofing).
				if targetDN != nil {
					if ugDN, err := ldap.ParseDN(ugNorm); err == nil && ugDN.Equal(targetDN) {
						return true
					}
				} else if strings.EqualFold(ugNorm, tNorm) {
					return true
				}
				continue
			}
			if strings.EqualFold(ugNorm, tNorm) || strings.EqualFold(extractCN(ugNorm), tNorm) {
				return true
			}
		}
	}
	return false
}

func extractCN(dn string) string {
	for _, part := range strings.Split(dn, ",") {
		part = strings.TrimSpace(part)
		if len(part) > 3 && strings.EqualFold(part[:3], "CN=") {
			return strings.TrimSpace(part[3:])
		}
	}
	return dn
}

func matchesClaims(claims map[string][]string, configured []string) bool {
	if len(claims) == 0 || len(configured) == 0 {
		return false
	}
	for _, matcher := range configured {
		parts := strings.SplitN(matcher, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		for _, actual := range claims[k] {
			if strings.EqualFold(strings.TrimSpace(actual), v) {
				return true
			}
		}
	}
	return false
}

// SessionManager issues and verifies HMAC-SHA256 signed session cookies backed by user_sessions in SQLite.
type SessionManager struct {
	store       *Store
	secret      []byte
	ttl         time.Duration
	devIdentity *Identity
}

// SetDevIdentity configures a synthetic fallback Identity when requests carry no valid session cookie.
// Intended strictly for local development behind --dev-auth; passing nil disables the bypass.
func (sm *SessionManager) SetDevIdentity(id *Identity) error {
	if id == nil {
		sm.devIdentity = nil
		return nil
	}
	switch id.Role {
	case RoleAdmin, RoleTechnician, RoleAuditor:
	default:
		return fmt.Errorf("invalid dev auth role %q (want admin, technician, or auditor)", id.Role)
	}
	cp := *id
	if strings.TrimSpace(cp.Subject) == "" {
		cp.Subject = "dev-admin"
	}
	if strings.TrimSpace(cp.Name) == "" {
		cp.Name = cp.Subject
	}
	if strings.TrimSpace(cp.Provider) == "" {
		cp.Provider = "dev"
	}
	if strings.TrimSpace(cp.SessionID) == "" {
		cp.SessionID = "dev-session"
	}
	sm.devIdentity = &cp
	return nil
}

func (sm *SessionManager) devFallbackIdentity() *Identity {
	if sm.devIdentity == nil {
		return nil
	}
	cp := *sm.devIdentity
	return &cp
}

// NewSessionManager creates a SessionManager using secretEnv (or an ephemeral 32-byte random key if unset).
func NewSessionManager(store *Store, secretEnv string, ttlMinutes int) (*SessionManager, error) {
	return NewSessionManagerWithOptions(store, secretEnv, ttlMinutes, false)
}

// NewSessionManagerWithOptions creates a SessionManager; when requirePersistent is true, secretEnv must supply >= 32 bytes.
func NewSessionManagerWithOptions(store *Store, secretEnv string, ttlMinutes int, requirePersistent bool) (*SessionManager, error) {
	var secret []byte
	if secretEnv != "" {
		if raw := strings.TrimSpace(os.Getenv(secretEnv)); raw != "" {
			decoded, err := hex.DecodeString(raw)
			if err == nil && len(decoded) >= 32 {
				secret = decoded
			} else if len(raw) >= 32 {
				secret = []byte(raw)
			}
		}
	}
	if len(secret) == 0 {
		if requirePersistent {
			return nil, fmt.Errorf("persistent session secret env var %q must be set (>= 32 bytes) in production builds", secretEnv)
		}
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("generating ephemeral session secret: %w", err)
		}
	}
	if ttlMinutes <= 0 {
		ttlMinutes = 480
	}
	return &SessionManager{
		store:  store,
		secret: secret,
		ttl:    time.Duration(ttlMinutes) * time.Minute,
	}, nil
}

// IssueCookie creates a DB-backed session row and sets an HttpOnly signed cookie on w.
func (sm *SessionManager) IssueCookie(ctx context.Context, w http.ResponseWriter, r *http.Request, id Identity) (Identity, error) {
	sessionID := protocol.NewUUID()
	expires := time.Now().UTC().Add(sm.ttl)
	_, err := sm.store.db.ExecContext(ctx, `
		INSERT INTO user_sessions (id, subject, name, role, provider, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		sessionID, id.Subject, id.Name, id.Role, id.Provider, expires,
	)
	if err != nil {
		return Identity{}, fmt.Errorf("creating user session: %w", err)
	}
	id.SessionID = sessionID
	id.ExpiresAt = expires.Format(time.RFC3339)

	mac := sm.sign(sessionID)
	cookieVal := sessionID + "." + base64.RawURLEncoding.EncodeToString(mac)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    cookieVal,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		SameSite: http.SameSiteLaxMode,
	})
	return id, nil
}

func isHTTPSRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// ClearCookie deletes the DB session and expires the browser cookie.
func (sm *SessionManager) ClearCookie(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if sid, ok := sm.verifyToken(c.Value); ok {
			_, _ = sm.store.db.ExecContext(ctx, "DELETE FROM user_sessions WHERE id = ?", sid)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// Authenticate validates the session cookie against HMAC signature and active DB record.
func (sm *SessionManager) Authenticate(r *http.Request) (*Identity, error) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		if fallback := sm.devFallbackIdentity(); fallback != nil {
			return fallback, nil
		}
		return nil, errors.New("missing session cookie")
	}
	sid, ok := sm.verifyToken(c.Value)
	if !ok {
		if fallback := sm.devFallbackIdentity(); fallback != nil {
			return fallback, nil
		}
		return nil, errors.New("invalid session signature")
	}
	var id Identity
	var expires time.Time
	err = sm.store.db.QueryRowContext(r.Context(), `
		SELECT id, subject, name, role, provider, expires_at
		FROM user_sessions WHERE id = ?`, sid).Scan(
		&id.SessionID, &id.Subject, &id.Name, &id.Role, &id.Provider, &expires,
	)
	if err != nil {
		if fallback := sm.devFallbackIdentity(); fallback != nil {
			return fallback, nil
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("session not found")
		}
		return nil, err
	}
	if time.Now().UTC().After(expires) {
		_, _ = sm.store.db.ExecContext(r.Context(), "DELETE FROM user_sessions WHERE id = ?", sid)
		if fallback := sm.devFallbackIdentity(); fallback != nil {
			return fallback, nil
		}
		return nil, errors.New("session expired")
	}
	id.ExpiresAt = expires.UTC().Format(time.RFC3339)
	return &id, nil
}

func (sm *SessionManager) sign(sessionID string) []byte {
	m := hmac.New(sha256.New, sm.secret)
	m.Write([]byte(sessionID))
	return m.Sum(nil)
}

func (sm *SessionManager) verifyToken(val string) (string, bool) {
	parts := strings.SplitN(val, ".", 2)
	if len(parts) != 2 {
		return "", false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	expected := sm.sign(parts[0])
	if subtle.ConstantTimeCompare(sig, expected) != 1 {
		return "", false
	}
	return parts[0], true
}

// SecurityHeaders adds HTTP security headers to Console responses.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if !strings.HasPrefix(r.URL.Path, "/viewer/") {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss: ws:; frame-ancestors 'self'; base-uri 'self'; object-src 'none'")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/auth/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if isHTTPSRequest(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func isSameOriginValue(rawOrigin, reqHost string, allowDevLocalhost bool) bool {
	u, err := url.Parse(strings.TrimSpace(rawOrigin))
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, reqHost) {
		return true
	}
	if allowDevLocalhost {
		h := strings.ToLower(u.Hostname())
		if h == "localhost" || h == "127.0.0.1" {
			return true
		}
	}
	return false
}

// CSRFProtection enforces Sec-Fetch-Site/Origin same-origin checks and JSON Content-Type on mutating routes.
func CSRFProtection(allowDevLocalhost bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
			default:
				next.ServeHTTP(w, r)
				return
			}
			// Machine-to-machine enrollment uses X-Enrollment-Key, and viewer proxy validates Origin itself.
			p := r.URL.Path
			if p == "/api/enroll" || strings.HasPrefix(p, "/viewer/") {
				next.ServeHTTP(w, r)
				return
			}
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeJSONError(w, http.StatusForbidden, "ERR_CSRF", "cross-site request blocked")
				return
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				if !isSameOriginValue(origin, r.Host, allowDevLocalhost) {
					writeJSONError(w, http.StatusForbidden, "ERR_CSRF", "cross-origin request blocked")
					return
				}
			}
			if r.ContentLength > 0 && p != "/api/releases" && !strings.HasSuffix(p, "/files/upload") && !strings.HasPrefix(p, "/auth/") {
				ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
				if ct != "" && !strings.HasPrefix(ct, "application/json") {
					writeJSONError(w, http.StatusUnsupportedMediaType, "ERR_CONTENT_TYPE", "Content-Type must be application/json")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAuth enforces an authenticated session cookie.
func (sm *SessionManager) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := sm.Authenticate(r)
		if err != nil {
			writeJSONError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}

// RequireRoles enforces that the authenticated user holds one of allowedRoles.
func RequireRoles(allowedRoles ...string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedRoles))
	for _, r := range allowedRoles {
		allowed[r] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, ok := IdentityFromContext(r.Context())
			if !ok {
				writeJSONError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
				return
			}
			if _, permitted := allowed[id.Role]; !permitted {
				writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "insufficient permissions")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{
		"error":   code,
		"message": message,
	})
}
