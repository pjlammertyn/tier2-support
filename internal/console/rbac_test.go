package console

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tier2-support/internal/config"
)

type mockLDAP struct {
	displayName string
	groups      []string
	err         error
}

func (m mockLDAP) AuthenticateAndResolveGroups(_ context.Context, _, _ string) (string, []string, error) {
	return m.displayName, m.groups, m.err
}

func TestRBACResolverPrecedence(t *testing.T) {
	r := NewRBACResolver(config.RBACConfig{
		AdminGroups:      []string{"CN=GG-Tier2Support-Admins,OU=SecurityGroups,DC=corp,DC=lan"},
		TechnicianGroups: []string{"Tier2Support-Techs"},
		AuditorGroups:    []string{"Tier2Support-Auditors"},
		AdminClaims:      []string{"role=tier2_admin"},
	})

	// Bare CN must not satisfy a full-DN target (prevents cross-OU spoofing).
	role, err := r.Resolve([]string{"Tier2Support-Techs", "GG-Tier2Support-Admins"}, nil)
	if err != nil || role != RoleTechnician {
		t.Fatalf("expected bare CN not to match DN admin target (technician), got role=%q err=%v", role, err)
	}

	role, err = r.Resolve([]string{"Tier2Support-Techs", "CN=GG-Tier2Support-Admins,OU=SecurityGroups,DC=corp,DC=lan"}, nil)
	if err != nil || role != RoleAdmin {
		t.Fatalf("expected admin precedence with full DN, got role=%q err=%v", role, err)
	}

	role, err = r.Resolve([]string{"CN=Tier2Support-Techs,OU=Groups,DC=corp,DC=lan"}, nil)
	if err != nil || role != RoleTechnician {
		t.Fatalf("expected technician via CN extraction, got role=%q err=%v", role, err)
	}

	role, err = r.Resolve(nil, map[string][]string{"role": {"tier2_admin"}})
	if err != nil || role != RoleAdmin {
		t.Fatalf("expected admin via claim matcher, got role=%q err=%v", role, err)
	}

	if _, err := r.Resolve([]string{"Unrelated-Group"}, nil); err == nil {
		t.Fatal("expected ErrAccessDenied for unmatched user")
	}
}

func TestOIDCMFAAMRRequirement(t *testing.T) {
	store := openTestStore(t)
	rbac := NewRBACResolver(config.RBACConfig{
		TechnicianGroups: []string{"Tier2Support-Techs"},
	})
	sm, err := NewSessionManager(store, "", 60)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}

	auth := &OIDCAuthenticator{
		cfg: config.OIDCConfig{
			GroupsClaim:  "groups",
			MFAAMRValues: []string{"mfa", "hwk"},
		},
		authCfg: config.AuthConfig{RequireMFA: true},
		rbac:    rbac,
		sessions: sm,
		store:   store,
	}

	// Single-factor login without amr must fail.
	_, err = auth.VerifyClaimsAndResolve(context.Background(), "user1", map[string]any{
		"groups": []any{"Tier2Support-Techs"},
		"amr":    []any{"pwd"},
	})
	if err == nil {
		t.Fatal("expected MFA failure when amr lacks mfa/hwk")
	}

	ident, err := auth.VerifyClaimsAndResolve(context.Background(), "user1", map[string]any{
		"name":   "Alice Tech",
		"groups": []any{"Tier2Support-Techs"},
		"amr":    []any{"pwd", "mfa"},
	})
	if err != nil || ident.Role != RoleTechnician {
		t.Fatalf("expected technician identity, got %+v err=%v", ident, err)
	}
}

func TestADLoginWithTOTPStepUp(t *testing.T) {
	store := openTestStore(t)
	rbac := NewRBACResolver(config.RBACConfig{
		AdminGroups: []string{"Tier2Support-Admins"},
	})
	sm, err := NewSessionManager(store, "", 60)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}

	ad := &ADAuthenticator{
		cfg:      config.ADConfig{Enabled: true, RequireTOTPStepUp: true},
		authCfg:  config.AuthConfig{RequireMFA: true},
		rbac:     rbac,
		sessions: sm,
		store:    store,
		client: mockLDAP{
			displayName: "Bob Admin",
			groups:      []string{"Tier2Support-Admins"},
		},
	}

	// Step 1: initial password login with AllowSelfEnrollTOTP=false fails closed (403 ERR_TOTP_ENROLLMENT_REQUIRED).
	body1, _ := json.Marshal(adLoginRequest{Username: "bob", Password: "secret"})
	req1 := httptest.NewRequest(http.MethodPost, "/auth/ad/login", bytes.NewReader(body1))
	rec1 := httptest.NewRecorder()
	ad.HandleLogin(rec1, req1)
	if rec1.Code != http.StatusForbidden || !strings.Contains(rec1.Body.String(), "ERR_TOTP_ENROLLMENT_REQUIRED") {
		t.Fatalf("expected 403 ERR_TOTP_ENROLLMENT_REQUIRED, got %d: %s", rec1.Code, rec1.Body.String())
	}

	// Step 1b: admin-approved TOTP enrollment provisions encrypted secret.
	if _, err := ad.AdminEnrollTOTP(t.Context(), "bob"); err != nil {
		t.Fatalf("AdminEnrollTOTP: %v", err)
	}

	// Step 1c: login now returns 401 enrollment challenge prompting confirmation code.
	req1c := httptest.NewRequest(http.MethodPost, "/auth/ad/login", bytes.NewReader(body1))
	rec1c := httptest.NewRecorder()
	ad.HandleLogin(rec1c, req1c)
	if rec1c.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 enrollment challenge after AdminEnrollTOTP, got %d: %s", rec1c.Code, rec1c.Body.String())
	}

	var storedSecret string
	if err := store.db.QueryRow("SELECT secret_b32 FROM user_totp WHERE username = 'bob'").Scan(&storedSecret); err != nil {
		t.Fatalf("loading generated TOTP secret: %v", err)
	}
	if !strings.HasPrefix(storedSecret, "enc:v1:") {
		t.Fatalf("expected TOTP secret encrypted at rest with enc:v1:, got %q", storedSecret)
	}
	secret, err := ad.decryptTOTPSecret("bob", storedSecret)
	if err != nil {
		t.Fatalf("decryptTOTPSecret: %v", err)
	}
	code, err := ComputeTOTPCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("ComputeTOTPCode: %v", err)
	}

	// Step 2: submit valid TOTP code -> 200 OK + session cookie.
	body2, _ := json.Marshal(adLoginRequest{Username: "bob", Password: "secret", TOTPCode: code})
	req2 := httptest.NewRequest(http.MethodPost, "/auth/ad/login", bytes.NewReader(body2))
	rec2 := httptest.NewRecorder()
	ad.HandleLogin(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK after TOTP, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if len(rec2.Result().Cookies()) == 0 {
		t.Fatal("expected tier2_session cookie to be set")
	}

	// Step 3: replaying the same TOTP code must be rejected.
	req3 := httptest.NewRequest(http.MethodPost, "/auth/ad/login", bytes.NewReader(body2))
	rec3 := httptest.NewRecorder()
	ad.HandleLogin(rec3, req3)
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("expected replayed TOTP code rejected with 401, got %d: %s", rec3.Code, rec3.Body.String())
	}

	// Step 4: OIDC admin without a TOTP record fails closed on verifyStepUpTOTP when RequireMFA is enabled.
	if status, errCode, _, ok := ad.verifyStepUpTOTP(t.Context(), &Identity{Subject: "oidc-admin-no-totp", Role: RoleAdmin, Provider: "oidc"}, "123456"); ok || status != http.StatusForbidden {
		t.Fatalf("expected OIDC admin without TOTP to fail closed (403), got ok=%v status=%d code=%s", ok, status, errCode)
	}
}

func TestSessionManagerDevAuthBypass(t *testing.T) {
	store := openTestStore(t)
	sm, err := NewSessionManager(store, "", 60)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}

	adminOnly := sm.RequireAuth(RequireRoles(RoleAdmin)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFromContext(r.Context())
		writeJSON(w, http.StatusOK, id)
	})))

	// 1. Disabled by default: unauthenticated request gets 401.
	rec1 := httptest.NewRecorder()
	adminOnly.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/auth/me", nil))
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when dev auth disabled, got %d", rec1.Code)
	}

	// 2. Invalid role must be rejected.
	if err := sm.SetDevIdentity(&Identity{Subject: "x", Role: "superuser"}); err == nil {
		t.Fatal("expected invalid dev auth role error")
	}

	// 3. Enabled: unauthenticated request succeeds with synthetic admin identity.
	if err := sm.SetDevIdentity(&Identity{Subject: "dev-admin", Name: "Dev Admin", Role: RoleAdmin, Provider: "dev"}); err != nil {
		t.Fatalf("SetDevIdentity: %v", err)
	}
	rec2 := httptest.NewRecorder()
	adminOnly.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/auth/me", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 when dev auth enabled, got %d: %s", rec2.Code, rec2.Body.String())
	}
	var got Identity
	if err := json.Unmarshal(rec2.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if got.Subject != "dev-admin" || got.Role != RoleAdmin || got.Provider != "dev" {
		t.Fatalf("unexpected dev identity: %+v", got)
	}

	// 4. Valid real session cookie still takes precedence over dev fallback.
	cookieRec := httptest.NewRecorder()
	if _, err := sm.IssueCookie(context.Background(), cookieRec, httptest.NewRequest(http.MethodPost, "/", nil), Identity{
		Subject:  "real-tech",
		Name:     "Real Tech",
		Role:     RoleTechnician,
		Provider: "oidc",
	}); err != nil {
		t.Fatalf("IssueCookie: %v", err)
	}
	reqWithCookie := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	for _, c := range cookieRec.Result().Cookies() {
		reqWithCookie.AddCookie(c)
	}
	rec3 := httptest.NewRecorder()
	sm.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFromContext(r.Context())
		writeJSON(w, http.StatusOK, id)
	})).ServeHTTP(rec3, reqWithCookie)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 with real cookie, got %d", rec3.Code)
	}
	var cookieIdent Identity
	_ = json.Unmarshal(rec3.Body.Bytes(), &cookieIdent)
	if cookieIdent.Subject != "real-tech" || cookieIdent.Role != RoleTechnician {
		t.Fatalf("expected real cookie identity to win, got %+v", cookieIdent)
	}

	// 5. Passing nil restores strict authentication.
	if err := sm.SetDevIdentity(nil); err != nil {
		t.Fatalf("disabling dev identity: %v", err)
	}
	rec4 := httptest.NewRecorder()
	adminOnly.ServeHTTP(rec4, httptest.NewRequest(http.MethodGet, "/auth/me", nil))
	if rec4.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after disabling dev auth, got %d", rec4.Code)
	}
}

func TestCSRFAndSecurityHeadersMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	wrapped := SecurityHeaders(CSRFProtection(false)(okHandler))

	// Cross-site Sec-Fetch-Site must be blocked on mutating API requests.
	reqCross := httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewReader([]byte(`{}`)))
	reqCross.Host = "console.example.com"
	reqCross.Header.Set("Content-Type", "application/json")
	reqCross.Header.Set("Sec-Fetch-Site", "cross-site")
	recCross := httptest.NewRecorder()
	wrapped.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Sec-Fetch-Site, got %d", recCross.Code)
	}

	// Mismatched Origin must be blocked.
	reqOrig := httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewReader([]byte(`{}`)))
	reqOrig.Host = "console.example.com"
	reqOrig.Header.Set("Content-Type", "application/json")
	reqOrig.Header.Set("Origin", "https://evil.example.net")
	recOrig := httptest.NewRecorder()
	wrapped.ServeHTTP(recOrig, reqOrig)
	if recOrig.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched Origin, got %d", recOrig.Code)
	}

	// Same-origin JSON POST passes and gets console CSP header.
	reqSame := httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewReader([]byte(`{}`)))
	reqSame.Host = "console.example.com"
	reqSame.Header.Set("Content-Type", "application/json")
	reqSame.Header.Set("Origin", "https://console.example.com")
	recSame := httptest.NewRecorder()
	wrapped.ServeHTTP(recSame, reqSame)
	if recSame.Code != http.StatusOK {
		t.Fatalf("expected 200 for same-origin JSON POST, got %d", recSame.Code)
	}
	if recSame.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("expected CSP header on console route")
	}

	// /viewer/ omits default CSP so ServeViewer sets its path-scoped CSP.
	reqViewer := httptest.NewRequest(http.MethodGet, "/viewer/sess-1/", nil)
	recViewer := httptest.NewRecorder()
	wrapped.ServeHTTP(recViewer, reqViewer)
	if recViewer.Header().Get("Content-Security-Policy") != "" {
		t.Fatalf("expected SecurityHeaders to skip CSP on /viewer/, got %q", recViewer.Header().Get("Content-Security-Policy"))
	}
}
