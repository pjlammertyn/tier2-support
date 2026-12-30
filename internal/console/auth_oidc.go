package console

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"tier2-support/internal/config"
)

const oidcStateCookieName = "tier2_oidc_state"
const maxOIDCPendingStates = 4096

type oidcPendingState struct {
	Verifier  string
	Nonce     string
	ExpiresAt time.Time
}

// OIDCAuthenticator implements OIDC Authorization Code + PKCE (S256), MFA amr check, and claim/group extraction.
type OIDCAuthenticator struct {
	cfg      config.OIDCConfig
	authCfg  config.AuthConfig
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauthCfg oauth2.Config
	rbac     *RBACResolver
	sessions *SessionManager
	store    *Store

	mu      sync.Mutex
	pending map[string]oidcPendingState
}

// NewOIDCAuthenticator initializes OIDC provider discovery when OIDC is enabled.
func NewOIDCAuthenticator(ctx context.Context, authCfg config.AuthConfig, rbac *RBACResolver, sessions *SessionManager, store *Store) (*OIDCAuthenticator, error) {
	a := &OIDCAuthenticator{
		cfg:      authCfg.OIDC,
		authCfg:  authCfg,
		rbac:     rbac,
		sessions: sessions,
		store:    store,
		pending:  make(map[string]oidcPendingState),
	}
	if !authCfg.OIDC.Enabled || authCfg.OIDC.IssuerURL == "" {
		return a, nil
	}
	provider, err := oidc.NewProvider(ctx, authCfg.OIDC.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("discovering OIDC issuer %q: %w", authCfg.OIDC.IssuerURL, err)
	}
	a.provider = provider
	a.verifier = provider.Verifier(&oidc.Config{ClientID: authCfg.OIDC.ClientID})
	a.oauthCfg = oauth2.Config{
		ClientID:     authCfg.OIDC.ClientID,
		ClientSecret: authCfg.OIDC.ClientSecret,
		RedirectURL:  authCfg.OIDC.RedirectURL,
		Endpoint:     provider.Endpoint(),
		Scopes:       authCfg.OIDC.Scopes,
	}
	return a, nil
}

// HandleLogin starts the PKCE S256 authorization redirect to the configured OIDC provider.
func (a *OIDCAuthenticator) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if a.provider == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_OIDC_DISABLED", "OIDC provider is not configured")
		return
	}
	state := randomURLToken(24)
	nonce := randomURLToken(24)
	verifier := randomURLToken(48)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	a.mu.Lock()
	a.prunePendingLocked()
	if len(a.pending) >= maxOIDCPendingStates {
		var oldestKey string
		var oldestExp time.Time
		for k, v := range a.pending {
			if oldestKey == "" || v.ExpiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.ExpiresAt
			}
		}
		if oldestKey != "" {
			delete(a.pending, oldestKey)
		}
	}
	a.pending[state] = oidcPendingState{
		Verifier:  verifier,
		Nonce:     nonce,
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute),
	}
	a.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    state,
		Path:     "/auth/oidc/callback",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})

	authURL := a.oauthCfg.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// HandleCallback validates state, nonce, PKCE exchange, MFA amr claims, and RBAC mapping.
func (a *OIDCAuthenticator) HandleCallback(w http.ResponseWriter, r *http.Request) {
	if a.provider == nil || a.verifier == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_OIDC_DISABLED", "OIDC provider is not configured")
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	stateCookie, cookieErr := r.Cookie(oidcStateCookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/auth/oidc/callback",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
	if cookieErr != nil || state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(stateCookie.Value)) != 1 {
		_, _ = a.store.AppendAudit(r.Context(), "unknown", "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider": "oidc",
			"reason":   "state_cookie_mismatch",
		})
		writeJSONError(w, http.StatusUnauthorized, "ERR_OIDC_STATE", "invalid or unbound OIDC state")
		return
	}

	a.mu.Lock()
	st, ok := a.pending[state]
	if ok {
		delete(a.pending, state)
	}
	a.mu.Unlock()

	if !ok || time.Now().UTC().After(st.ExpiresAt) || code == "" {
		_, _ = a.store.AppendAudit(r.Context(), "unknown", "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider": "oidc",
			"reason":   "invalid_or_expired_state",
		})
		writeJSONError(w, http.StatusUnauthorized, "ERR_OIDC_STATE", "invalid or expired OIDC state")
		return
	}

	token, err := a.oauthCfg.Exchange(r.Context(), code, oauth2.SetAuthURLParam("code_verifier", st.Verifier))
	if err != nil {
		_, _ = a.store.AppendAudit(r.Context(), "unknown", "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider": "oidc",
			"reason":   "token_exchange_failed",
		})
		writeJSONError(w, http.StatusUnauthorized, "ERR_OIDC_EXCHANGE", "OIDC token exchange failed")
		return
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		writeJSONError(w, http.StatusUnauthorized, "ERR_OIDC_TOKEN", "missing id_token")
		return
	}

	idToken, err := a.verifier.Verify(r.Context(), rawIDToken)
	if err != nil {
		_, _ = a.store.AppendAudit(r.Context(), "unknown", "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider": "oidc",
			"reason":   "id_token_verification_failed",
		})
		writeJSONError(w, http.StatusUnauthorized, "ERR_OIDC_VERIFY", "ID token verification failed")
		return
	}
	if idToken.Nonce != st.Nonce {
		_, _ = a.store.AppendAudit(r.Context(), idToken.Subject, "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider": "oidc",
			"reason":   "nonce_mismatch",
		})
		writeJSONError(w, http.StatusUnauthorized, "ERR_OIDC_NONCE", "ID token nonce mismatch")
		return
	}

	var rawClaims map[string]any
	if err := idToken.Claims(&rawClaims); err != nil {
		writeJSONError(w, http.StatusUnauthorized, "ERR_OIDC_CLAIMS", "failed to parse ID token claims")
		return
	}

	ident, err := a.VerifyClaimsAndResolve(r.Context(), idToken.Subject, rawClaims)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "ERR_AUTH_DENIED", err.Error())
		return
	}
	if _, err := a.sessions.IssueCookie(r.Context(), w, r, ident); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_SESSION_ISSUE", "failed to create session")
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// VerifyClaimsAndResolve validates MFA amr requirements and resolves RBAC role from OIDC claims.
func (a *OIDCAuthenticator) VerifyClaimsAndResolve(ctx context.Context, subject string, rawClaims map[string]any) (Identity, error) {
	if a.authCfg.RequireMFA {
		amrs := extractStringSlice(rawClaims["amr"])
		if !hasIntersection(amrs, a.cfg.MFAAMRValues) {
			_, _ = a.store.AppendAudit(ctx, subject, "unknown", "AUTH_FAIL", "", "", map[string]any{
				"provider": "oidc",
				"reason":   "mfa_amr_missing",
				"amr":      amrs,
			})
			return Identity{}, errors.New("MFA authentication method reference (amr) is required")
		}
	}

	var groups []string
	if a.cfg.GroupsClaim != "" {
		groups = append(groups, extractStringSlice(rawClaims[a.cfg.GroupsClaim])...)
	}
	if a.cfg.RolesClaim != "" {
		groups = append(groups, extractStringSlice(rawClaims[a.cfg.RolesClaim])...)
	}

	claimsMap := make(map[string][]string)
	for k, v := range rawClaims {
		vals := extractStringSlice(v)
		if len(vals) > 0 {
			claimsMap[k] = vals
		}
	}

	role, err := a.rbac.Resolve(groups, claimsMap)
	if err != nil {
		_, _ = a.store.AppendAudit(ctx, subject, "unknown", "AUTH_FAIL", "", "", map[string]string{
			"provider": "oidc",
			"reason":   "rbac_unmatched",
		})
		return Identity{}, ErrAccessDenied
	}

	displayName := firstString(rawClaims["name"], rawClaims["preferred_username"], rawClaims["email"], subject)
	if subject == "" {
		subject = displayName
	}

	_, _ = a.store.AppendAudit(ctx, subject, role, "AUTH_LOGIN", "", "", map[string]string{
		"provider": "oidc",
	})
	return Identity{
		Subject:  subject,
		Name:     displayName,
		Role:     role,
		Provider: "oidc",
	}, nil
}

func (a *OIDCAuthenticator) prunePendingLocked() {
	now := time.Now().UTC()
	for k, v := range a.pending {
		if now.After(v.ExpiresAt) {
			delete(a.pending, k)
		}
	}
}

func extractStringSlice(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			} else if item != nil {
				b, err := json.Marshal(item)
				if err == nil {
					out = append(out, strings.Trim(string(b), `"`))
				}
			}
		}
		return out
	default:
		return nil
	}
}

func hasIntersection(actual, allowed []string) bool {
	for _, a := range actual {
		for _, b := range allowed {
			if strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) {
				return true
			}
		}
	}
	return false
}

func firstString(vals ...any) string {
	for _, v := range vals {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func randomURLToken(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
