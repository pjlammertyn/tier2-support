package console

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tier2-support/internal/branding"
	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

func newTestServer(t *testing.T) (*Server, *Store, *Hub) {
	t.Helper()
	store := openTestStore(t)
	cfg := config.DefaultConsoleConfig()
	cfg.Server.EnrollmentTokens = []string{"enroll-secret-123"}
	cfg.Storage.ReleasesDir = t.TempDir()

	relay := NewRelay(store, "10.0.50.10", 3478)
	hub := NewHub(store, relay)
	um := NewUnattendedManager(cfg.Unattended, store, hub, relay)
	rm, err := NewReleaseManager(cfg.Storage.ReleasesDir, store, hub)
	if err != nil {
		t.Fatalf("NewReleaseManager: %v", err)
	}
	hub.SetManagers(um, rm)

	sm, err := NewSessionManager(store, "", 60)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	rbac := NewRBACResolver(cfg.RBAC)
	oidcAuth, _ := NewOIDCAuthenticator(t.Context(), config.AuthConfig{}, rbac, sm, store)
	adAuth, _ := NewADAuthenticator(config.AuthConfig{}, rbac, sm, store)

	srv, err := NewServer(cfg, store, hub, relay, um, rm, sm, oidcAuth, adAuth)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, store, hub
}

func issueCookieForTest(t *testing.T, srv *Server, subject, role string) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, err := srv.sessions.IssueCookie(t.Context(), rec, req, Identity{
		Subject:  subject,
		Name:     subject,
		Role:     role,
		Provider: "oidc",
	}); err != nil {
		t.Fatalf("IssueCookie: %v", err)
	}
	return rec.Result().Cookies()[0]
}

func TestEnrollmentAndEmergencyKillAndRBAC(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()

	// Create ephemeral Agent CA keypair.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Tier2 Test Agent CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	srv.SetAgentCA(caCert, caKey)

	// Generate agent CSR.
	agKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "WORKSTATION-01"},
	}, agKey)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	enrollBody, _ := json.Marshal(enrollRequest{
		HardwareUUID: "uuid-ws-01",
		Hostname:     "WORKSTATION-01",
		OSVersion:    "Windows 11",
		CSRPEM:       string(csrPEM),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	req.Header.Set("X-Enrollment-Key", "enroll-secret-123")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created from /api/enroll, got %d: %s", rec.Code, rec.Body.String())
	}

	var enrollResp map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &enrollResp)
	machineID := enrollResp["machine_id"]
	if machineID == "" || enrollResp["client_cert_pem"] == "" {
		t.Fatalf("unexpected enroll response: %+v", enrollResp)
	}

	// Verify auditor is denied admin/tech write operations, while admin succeeds on kill-all.
	auditorCookie := issueCookieForTest(t, srv, "aud1", RoleAuditor)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)

	killReq := httptest.NewRequest(http.MethodPost, "/api/emergency/kill-all", bytes.NewReader([]byte(`{"reason":"test"}`)))
	killReq.AddCookie(techCookie)
	killRec := httptest.NewRecorder()
	handler.ServeHTTP(killRec, killReq)
	if killRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for technician calling kill-all, got %d", killRec.Code)
	}

	// Seed active sessions across multiple engineers and attach a mock UI WebSocket client.
	hub.mu.Lock()
	hub.agents[machineID] = &agentConn{machineID: machineID}
	uiSend := make(chan []byte, 32)
	hub.uiClients["test-ui-kill"] = &uiClient{id: "test-ui-kill", role: RoleTechnician, send: uiSend}
	hub.mu.Unlock()
	defer func() {
		hub.mu.Lock()
		delete(hub.uiClients, "test-ui-kill")
		hub.mu.Unlock()
	}()
	sess1ID := protocol.NewUUID()
	sess2ID := protocol.NewUUID()
	for _, s := range []struct {
		id   string
		tech string
	}{
		{sess1ID, "tech1"},
		{sess2ID, "tech2"},
	} {
		_, _ = store.db.Exec(`
			INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
			VALUES (?, ?, ?, ?, 'oidc', 'INC-99', 'attended', 'granted', 'active', 1, 'tok', 'key', ?, ?)`,
			s.id, machineID, s.tech, s.tech, time.Now().UTC(), time.Now().UTC().Add(time.Hour),
		)
	}

	adminKillReq := httptest.NewRequest(http.MethodPost, "/api/emergency/kill-all", bytes.NewReader([]byte(`{"reason":"incident"}`)))
	adminKillReq.AddCookie(adminCookie)
	adminKillRec := httptest.NewRecorder()
	handler.ServeHTTP(adminKillRec, adminKillReq)
	if adminKillRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for admin kill-all, got %d: %s", adminKillRec.Code, adminKillRec.Body.String())
	}

	killedUpdates := map[string]bool{}
	sawEmergencyKill := false
	for len(uiSend) > 0 {
		raw := <-uiSend
		var ev UIEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "SESSION_UPDATED":
			b, _ := json.Marshal(ev.Payload)
			var sess Session
			if _ = json.Unmarshal(b, &sess); sess.Status == "killed" && !sess.ViewerConnected {
				killedUpdates[sess.ID] = true
			}
		case "EMERGENCY_KILL":
			sawEmergencyKill = true
		}
	}
	if !sawEmergencyKill || !killedUpdates[sess1ID] || !killedUpdates[sess2ID] {
		t.Fatalf("expected SESSION_UPDATED (killed) for %s & %s and EMERGENCY_KILL broadcast, sawKill=%v updates=%v", sess1ID, sess2ID, sawEmergencyKill, killedUpdates)
	}

	// Verify auditor can verify the hash-chained audit log.
	verifyReq := httptest.NewRequest(http.MethodGet, "/api/audit/verify", nil)
	verifyReq.AddCookie(auditorCookie)
	verifyRec := httptest.NewRecorder()
	handler.ServeHTTP(verifyRec, verifyReq)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/audit/verify, got %d", verifyRec.Code)
	}
	var verifyOut AuditVerifyResult
	_ = json.Unmarshal(verifyRec.Body.Bytes(), &verifyOut)
	if !verifyOut.Valid || verifyOut.VerifiedRows < 2 {
		t.Fatalf("expected valid audit verification, got %+v", verifyOut)
	}
}

func TestAuditLogsPagedEndpointAndCompatibility(t *testing.T) {
	srv, store, _ := newTestServer(t)
	handler := srv.Handler()
	auditorCookie := issueCookieForTest(t, srv, "aud1", RoleAuditor)

	if _, err := store.AppendAudit(t.Context(), "zoe", RoleAdmin, "POLICY_UPDATED", "", "INC-1", nil); err != nil {
		t.Fatalf("AppendAudit 1: %v", err)
	}
	if _, err := store.AppendAudit(t.Context(), "amy", RoleTechnician, "SESSION_STARTED", "", "INC-2", nil); err != nil {
		t.Fatalf("AppendAudit 2: %v", err)
	}

	// Legacy unpaged endpoint preserves JSON array response.
	arrReq := httptest.NewRequest(http.MethodGet, "/api/audit/logs", nil)
	arrReq.AddCookie(auditorCookie)
	arrRec := httptest.NewRecorder()
	handler.ServeHTTP(arrRec, arrReq)
	if arrRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from unpaged /api/audit/logs, got %d", arrRec.Code)
	}
	var flat []AuditLogEntry
	if err := json.Unmarshal(arrRec.Body.Bytes(), &flat); err != nil || len(flat) < 2 {
		t.Fatalf("expected array of >=2 audit entries, got err=%v body=%s", err, arrRec.Body.String())
	}

	// Paged endpoint supports actor sorting, filtering, and facet lists.
	pgReq := httptest.NewRequest(http.MethodGet, "/api/audit/logs?paged=true&sort_by=actor&sort_dir=asc&page=1&page_size=10", nil)
	pgReq.AddCookie(auditorCookie)
	pgRec := httptest.NewRecorder()
	handler.ServeHTTP(pgRec, pgReq)
	if pgRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from paged /api/audit/logs, got %d: %s", pgRec.Code, pgRec.Body.String())
	}
	var pg AuditLogPage
	if err := json.Unmarshal(pgRec.Body.Bytes(), &pg); err != nil {
		t.Fatalf("unmarshal AuditLogPage: %v", err)
	}
	if pg.Total < 2 || len(pg.Items) < 2 || pg.Items[0].ActorID != "amy" {
		t.Fatalf("expected sorted paged items with amy first, got %+v", pg)
	}
	if len(pg.Actions) == 0 || len(pg.Actors) == 0 {
		t.Fatalf("expected non-empty action and actor facets, got %+v", pg)
	}
}

func TestStaticHandlerServesSPAOrFallback(t *testing.T) {
	h := StaticHandler()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from StaticHandler, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "tier2-app") && !strings.Contains(body, "Tier2 Support Console API ready") {
		t.Fatalf("unexpected static response body: %q", body)
	}
}

func TestAdminMintAndSingleUseEnrollmentToken(t *testing.T) {
	srv, _, _ := newTestServer(t)
	handler := srv.Handler()

	// Initialize ephemeral Agent CA.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Tier2 Test Agent CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	srv.SetAgentCA(caCert, caKey)

	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)

	// Technician cannot mint enrollment tokens.
	techReq := httptest.NewRequest(http.MethodPost, "/api/enrollment-tokens", nil)
	techReq.AddCookie(techCookie)
	techRec := httptest.NewRecorder()
	handler.ServeHTTP(techRec, techReq)
	if techRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for technician minting enrollment token, got %d", techRec.Code)
	}

	// Admin mints a single-use enrollment token.
	mintReq := httptest.NewRequest(http.MethodPost, "/api/enrollment-tokens", nil)
	mintReq.AddCookie(adminCookie)
	mintRec := httptest.NewRecorder()
	handler.ServeHTTP(mintRec, mintReq)
	if mintRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", mintRec.Code, mintRec.Body.String())
	}
	var mintResp map[string]string
	_ = json.Unmarshal(mintRec.Body.Bytes(), &mintResp)
	tok := mintResp["enrollment_token"]
	if tok == "" || mintResp["token_hash"] == "" {
		t.Fatalf("unexpected mint response: %+v", mintResp)
	}

	// Enroll first machine with the minted token -> 201 Created.
	agKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "CWICT1"},
	}, agKey)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	enrollBody, _ := json.Marshal(enrollRequest{
		HardwareUUID: "uuid-cwict1",
		Hostname:     "CWICT1",
		CSRPEM:       string(csrPEM),
	})

	req1 := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	req1.Header.Set("X-Enrollment-Key", tok)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created on first use of minted token, got %d: %s", rec1.Code, rec1.Body.String())
	}

	// Duplicate hardware_uuid must be rejected with 409 Conflict.
	req2 := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	req2.Header.Set("X-Enrollment-Key", tok)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate hardware_uuid, got %d: %s", rec2.Code, rec2.Body.String())
	}

	// Replay the same single-use token with a fresh hardware_uuid -> 403 Forbidden.
	agKey2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER2, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "CWICT2"},
	}, agKey2)
	csrPEM2 := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER2})
	enrollBody2, _ := json.Marshal(enrollRequest{
		HardwareUUID: "uuid-cwict2",
		Hostname:     "CWICT2",
		CSRPEM:       string(csrPEM2),
	})
	req3 := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody2))
	req3.Header.Set("X-Enrollment-Key", tok)
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on token replay, got %d: %s", rec3.Code, rec3.Body.String())
	}
}

func TestEnrollmentTokenTTLListAndRevoke(t *testing.T) {
	srv, store, _ := newTestServer(t)
	handler := srv.Handler()

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Tier2 Test Agent CA 2"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	srv.SetAgentCA(caCert, caKey)

	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)
	auditorCookie := issueCookieForTest(t, srv, "aud1", RoleAuditor)

	// Invalid TTL rejected with 400.
	badMint := httptest.NewRequest(http.MethodPost, "/api/enrollment-tokens", bytes.NewReader([]byte(`{"ttl_minutes":1}`)))
	badMint.AddCookie(adminCookie)
	badMintRec := httptest.NewRecorder()
	handler.ServeHTTP(badMintRec, badMint)
	if badMintRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short ttl_minutes, got %d: %s", badMintRec.Code, badMintRec.Body.String())
	}

	// Mint token with explicit TTL.
	mintReq := httptest.NewRequest(http.MethodPost, "/api/enrollment-tokens", bytes.NewReader([]byte(`{"ttl_minutes":60}`)))
	mintReq.AddCookie(adminCookie)
	mintRec := httptest.NewRecorder()
	handler.ServeHTTP(mintRec, mintReq)
	if mintRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", mintRec.Code, mintRec.Body.String())
	}
	var mintResp map[string]string
	_ = json.Unmarshal(mintRec.Body.Bytes(), &mintResp)
	tok := mintResp["enrollment_token"]
	tokHash := mintResp["token_hash"]
	if tok == "" || tokHash == "" || mintResp["expires_at"] == "" {
		t.Fatalf("unexpected mint response: %+v", mintResp)
	}

	// Technician and auditor cannot list or revoke tokens.
	for _, c := range []*http.Cookie{techCookie, auditorCookie} {
		lr := httptest.NewRequest(http.MethodGet, "/api/enrollment-tokens", nil)
		lr.AddCookie(c)
		lrec := httptest.NewRecorder()
		handler.ServeHTTP(lrec, lr)
		if lrec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 listing tokens for role cookie %s, got %d", c.Value, lrec.Code)
		}
		dr := httptest.NewRequest(http.MethodDelete, "/api/enrollment-tokens/"+tokHash, nil)
		dr.AddCookie(c)
		drec := httptest.NewRecorder()
		handler.ServeHTTP(drec, dr)
		if drec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 revoking token for role cookie %s, got %d", c.Value, drec.Code)
		}
	}

	// Admin lists tokens -> metadata only (no plaintext token).
	listReq := httptest.NewRequest(http.MethodGet, "/api/enrollment-tokens", nil)
	listReq.AddCookie(adminCookie)
	listRec := httptest.NewRecorder()
	handler.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing tokens, got %d: %s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), tok) {
		t.Fatal("listing enrollment tokens must never leak plaintext token")
	}
	var listResp struct {
		Tokens []EnrollmentTokenRecord `json:"tokens"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode listResp: %v", err)
	}
	if len(listResp.Tokens) != 1 || listResp.Tokens[0].TokenHash != tokHash || listResp.Tokens[0].Status != "active" {
		t.Fatalf("unexpected token list: %+v", listResp.Tokens)
	}

	// Revoke token -> subsequent enroll rejected with 403.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/enrollment-tokens/"+tokHash, nil)
	delReq.AddCookie(adminCookie)
	delRec := httptest.NewRecorder()
	handler.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking token, got %d: %s", delRec.Code, delRec.Body.String())
	}
	agKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "REVOKED-PC"}}, agKey)
	enrollBody, _ := json.Marshal(enrollRequest{
		HardwareUUID: "uuid-revoked",
		Hostname:     "REVOKED-PC",
		CSRPEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	})
	enrReq := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	enrReq.Header.Set("X-Enrollment-Key", tok)
	enrRec := httptest.NewRecorder()
	handler.ServeHTTP(enrRec, enrReq)
	if enrRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 enrolling with revoked token, got %d: %s", enrRec.Code, enrRec.Body.String())
	}

	// Expired token -> rejected with 403.
	expTok, expHash, _, err := store.CreateEnrollmentTokenWithOptions(context.Background(), "adm1", 10*time.Minute)
	if err != nil {
		t.Fatalf("CreateEnrollmentTokenWithOptions: %v", err)
	}
	if _, err := store.db.ExecContext(context.Background(), "UPDATE enrollment_tokens SET expires_at = ? WHERE token_hash = ?", time.Now().UTC().Add(-time.Minute), expHash); err != nil {
		t.Fatalf("expiring token: %v", err)
	}
	expReq := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	expReq.Header.Set("X-Enrollment-Key", expTok)
	expRec := httptest.NewRecorder()
	handler.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 enrolling with expired token, got %d: %s", expRec.Code, expRec.Body.String())
	}
	if got := store.CountUnusedEnrollmentTokens(context.Background()); got != 0 {
		t.Fatalf("expected 0 active unused enrollment tokens, got %d", got)
	}
}

func TestStartSessionRequiresTicketOrReason(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()
	machine := seedTestMachine(t, store, hub, protocol.NewUUID())
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	cases := []struct {
		name       string
		payload    string
		wantStatus int
		wantTicket string
		wantReason string
	}{
		{
			name:       "both_empty_rejected",
			payload:    `{"mode":"attended"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "ticket_only_accepted",
			payload:    `{"ticket_ref":"INC-100","mode":"attended"}`,
			wantStatus: http.StatusAccepted,
			wantTicket: "INC-100",
		},
		{
			name:       "reason_only_accepted",
			payload:    `{"reason":"Printer spooler stuck","mode":"attended"}`,
			wantStatus: http.StatusAccepted,
			wantReason: "Printer spooler stuck",
		},
		{
			name:       "both_provided_accepted",
			payload:    `{"ticket_ref":"INC-101","reason":"Follow-up check","mode":"attended"}`,
			wantStatus: http.StatusAccepted,
			wantTicket: "INC-101",
			wantReason: "Follow-up check",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/machines/"+machine.ID+"/sessions/start", strings.NewReader(tc.payload))
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(techCookie)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusBadRequest {
				if !strings.Contains(rec.Body.String(), "ERR_MISSING_TICKET_OR_REASON") {
					t.Fatalf("expected ERR_MISSING_TICKET_OR_REASON, got %s", rec.Body.String())
				}
				return
			}
			var sess Session
			if err := json.Unmarshal(rec.Body.Bytes(), &sess); err != nil {
				t.Fatalf("unmarshal session: %v", err)
			}
			if sess.TicketRef != tc.wantTicket || sess.Reason != tc.wantReason {
				t.Fatalf("got ticket=%q reason=%q, want ticket=%q reason=%q", sess.TicketRef, sess.Reason, tc.wantTicket, tc.wantReason)
			}
		})
	}
}

func TestStoreMigrateAddsSessionReasonColumn(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	_, err = rawDB.Exec(`CREATE TABLE sessions (
		id TEXT PRIMARY KEY,
		machine_id TEXT NOT NULL,
		technician_id TEXT NOT NULL,
		technician_name TEXT NOT NULL,
		auth_provider TEXT NOT NULL,
		ticket_ref TEXT NOT NULL,
		session_mode TEXT NOT NULL DEFAULT 'attended',
		unattended_grant_id TEXT,
		consent_status TEXT NOT NULL DEFAULT 'pending',
		status TEXT NOT NULL,
		ephemeral_token TEXT,
		relay_hmac_key TEXT,
		ice_ufrag TEXT,
		started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME NOT NULL,
		ended_at DATETIME,
		end_reason TEXT
	);`)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("creating legacy sessions table: %v", err)
	}
	_ = rawDB.Close()

	store, err := OpenStore(dbPath, nil)
	if err != nil {
		t.Fatalf("OpenStore on legacy DB: %v", err)
	}
	defer func() { _ = store.Close() }()

	if _, err := store.db.Exec("SELECT reason FROM sessions LIMIT 1"); err != nil {
		t.Fatalf("expected reason column after migrate: %v", err)
	}
}

func TestBrandingEndpointsAndAgentSync(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()

	// 1. Public GET /api/branding & /api/branding/logo work without authentication.
	getReq := httptest.NewRequest(http.MethodGet, "/api/branding", nil)
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/branding status = %d, want 200: %s", getRec.Code, getRec.Body.String())
	}
	var initial BrandingResponse
	if err := json.Unmarshal(getRec.Body.Bytes(), &initial); err != nil {
		t.Fatalf("decode GET /api/branding: %v", err)
	}
	if initial.Effective.OrganizationName != branding.DefaultOrganizationName || len(initial.DefaultsByLanguage) != 3 {
		t.Fatalf("unexpected initial branding response: %+v", initial)
	}

	logoReq := httptest.NewRequest(http.MethodGet, "/api/branding/logo", nil)
	logoRec := httptest.NewRecorder()
	handler.ServeHTTP(logoRec, logoReq)
	if logoRec.Code != http.StatusOK || !strings.HasPrefix(logoRec.Header().Get("Content-Type"), "image/png") {
		t.Fatalf("GET /api/branding/logo = %d content-type=%q", logoRec.Code, logoRec.Header().Get("Content-Type"))
	}

	// 2. Technician cannot modify branding (403 Forbidden).
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)

	forbidReq := httptest.NewRequest(http.MethodPut, "/api/branding", strings.NewReader(`{"organization_name":"Nope"}`))
	forbidReq.AddCookie(techCookie)
	forbidRec := httptest.NewRecorder()
	handler.ServeHTTP(forbidRec, forbidReq)
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for technician PUT /api/branding, got %d", forbidRec.Code)
	}

	// 3. Invalid logo rejected with 400 Bad Request.
	badLogoReq := httptest.NewRequest(http.MethodPut, "/api/branding", strings.NewReader(`{"logo_base64":"bm90LWFuLWltYWdl"}`))
	badLogoReq.AddCookie(adminCookie)
	badLogoRec := httptest.NewRecorder()
	handler.ServeHTTP(badLogoRec, badLogoReq)
	if badLogoRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid logo image, got %d: %s", badLogoRec.Code, badLogoRec.Body.String())
	}

	// 4. Attach a pipe-backed agent and verify live SYNC_BRANDING frames arrive on update & reset.
	mid := protocol.NewUUID()
	_, err := store.UpsertEnrolledMachine(context.Background(), Machine{
		ID:              mid,
		HardwareUUID:    "hw-" + mid,
		Hostname:        "BRAND-TEST-PC",
		LANIP:           "10.0.10.50",
		CertFingerprint: "fp-" + mid,
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	frames := make(chan protocol.Envelope, 8)
	go func() {
		for {
			env, err := protocol.ReadFrame(c2)
			if err != nil {
				return
			}
			frames <- env
		}
	}()
	hub.mu.Lock()
	hub.agents[mid] = &agentConn{machineID: mid, ctrl: c1}
	hub.mu.Unlock()

	logoB64 := "data:image/png;base64," + base64.StdEncoding.EncodeToString(branding.DefaultLogoPNG())
	updatePayload, _ := json.Marshal(BrandingUpdateRequest{
		OrganizationName: "Hospital X",
		ConsoleTitle:     "Support X",
		ConsoleSubtitle:  "Remote Desk",
		Language:         "en",
		LogoBase64:       logoB64,
		Texts: branding.Texts{
			BtnAllow: "Grant X",
		},
	})
	putReq := httptest.NewRequest(http.MethodPut, "/api/branding", bytes.NewReader(updatePayload))
	putReq.AddCookie(adminCookie)
	putRec := httptest.NewRecorder()
	handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/branding status = %d: %s", putRec.Code, putRec.Body.String())
	}
	var updated BrandingResponse
	_ = json.Unmarshal(putRec.Body.Bytes(), &updated)
	if updated.Effective.OrganizationName != "Hospital X" || !updated.HasCustomLogo || updated.Effective.Texts.BtnAllow != "Grant X" {
		t.Fatalf("unexpected updated branding response: %+v", updated)
	}

	select {
	case env := <-frames:
		if env.Type != protocol.MsgSyncBranding {
			t.Fatalf("expected SYNC_BRANDING, got %s", env.Type)
		}
		var syncCmd protocol.SyncBrandingCommand
		_ = env.DecodePayload(&syncCmd)
		if syncCmd.OrganizationName != "Hospital X" || !syncCmd.HasCustomLogo || syncCmd.Texts.BtnAllow != "Grant X" {
			t.Fatalf("unexpected SYNC_BRANDING payload: %+v", syncCmd)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SYNC_BRANDING push")
	}

	// 5. Admin DELETE /api/branding resets overrides and pushes reset to connected agents.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/branding", nil)
	delReq.AddCookie(adminCookie)
	delRec := httptest.NewRecorder()
	handler.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/branding status = %d: %s", delRec.Code, delRec.Body.String())
	}
	var resetResp BrandingResponse
	_ = json.Unmarshal(delRec.Body.Bytes(), &resetResp)
	if resetResp.Effective.OrganizationName != branding.DefaultOrganizationName || resetResp.HasCustomLogo {
		t.Fatalf("unexpected reset branding response: %+v", resetResp)
	}

	select {
	case env := <-frames:
		if env.Type != protocol.MsgSyncBranding {
			t.Fatalf("expected SYNC_BRANDING on reset, got %s", env.Type)
		}
		var syncCmd protocol.SyncBrandingCommand
		_ = env.DecodePayload(&syncCmd)
		if syncCmd.OrganizationName != "" || syncCmd.HasCustomLogo {
			t.Fatalf("expected empty overrides on reset SYNC_BRANDING, got %+v", syncCmd)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SYNC_BRANDING reset push")
	}
}

func TestStoreMigrateAddsMachineCommentsColumn(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy-machines.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	_, err = rawDB.Exec(`CREATE TABLE machines (
		id TEXT PRIMARY KEY,
		hardware_uuid TEXT UNIQUE NOT NULL,
		hostname TEXT NOT NULL,
		lan_ip TEXT NOT NULL,
		os_version TEXT NOT NULL DEFAULT '',
		agent_version TEXT NOT NULL DEFAULT '',
		tailremote_version TEXT NOT NULL DEFAULT '',
		criticality_tier TEXT NOT NULL DEFAULT 'important',
		update_channel TEXT NOT NULL DEFAULT 'stable',
		auto_update INTEGER NOT NULL DEFAULT 1,
		unattended_predefined INTEGER NOT NULL DEFAULT 0,
		unattended_configured_by TEXT NOT NULL DEFAULT '',
		unattended_configured_at DATETIME,
		unattended_justification TEXT NOT NULL DEFAULT '',
		logged_in_user TEXT NOT NULL DEFAULT '',
		session_state TEXT NOT NULL DEFAULT 'offline',
		cert_fingerprint TEXT NOT NULL,
		tailremote_running INTEGER NOT NULL DEFAULT 0,
		integrity_ok INTEGER NOT NULL DEFAULT 1,
		last_seen_at DATETIME NOT NULL,
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);`)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("creating legacy machines table: %v", err)
	}
	_ = rawDB.Close()

	store, err := OpenStore(dbPath, nil)
	if err != nil {
		t.Fatalf("OpenStore on legacy DB: %v", err)
	}
	defer func() { _ = store.Close() }()

	inserted, err := store.UpsertEnrolledMachine(context.Background(), Machine{
		ID:              protocol.NewUUID(),
		HardwareUUID:    "hw-legacy-1",
		Hostname:        "LEGACY-PC",
		LANIP:           "10.0.0.55",
		CertFingerprint: "fp-legacy-1",
		Comments:        "First-floor kiosk",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine after migration: %v", err)
	}
	if inserted.Comments != "First-floor kiosk" {
		t.Fatalf("expected Comments='First-floor kiosk', got %q", inserted.Comments)
	}
}

func TestMachineCommentsEndpoint(t *testing.T) {
	srv, store, _ := newTestServer(t)
	handler := srv.Handler()

	mid := protocol.NewUUID()
	if _, err := store.UpsertEnrolledMachine(context.Background(), Machine{
		ID:              mid,
		HardwareUUID:    "hw-comment-" + mid,
		Hostname:        "COMMENT-PC",
		LANIP:           "10.0.12.20",
		CertFingerprint: "fp-comment-" + mid,
	}); err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}

	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)
	auditorCookie := issueCookieForTest(t, srv, "aud1", RoleAuditor)

	// 1. Auditor cannot update comments (403 Forbidden).
	audReq := httptest.NewRequest(http.MethodPut, "/api/machines/"+mid+"/comments", strings.NewReader(`{"comments":"Denied"}`))
	audReq.AddCookie(auditorCookie)
	audRec := httptest.NewRecorder()
	handler.ServeHTTP(audRec, audReq)
	if audRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor, got %d: %s", audRec.Code, audRec.Body.String())
	}

	// 2. Technician saves trimmed comments -> 200 OK + reflected in GET /api/machines & audit_logs.
	putReq := httptest.NewRequest(http.MethodPut, "/api/machines/"+mid+"/comments", strings.NewReader(`{"comments":"  Nursing station desk 3  "}`))
	putReq.AddCookie(techCookie)
	putRec := httptest.NewRecorder()
	handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for technician PUT comments, got %d: %s", putRec.Code, putRec.Body.String())
	}
	var updated Machine
	if err := json.Unmarshal(putRec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated machine: %v", err)
	}
	if updated.Comments != "Nursing station desk 3" {
		t.Fatalf("expected trimmed comments, got %q", updated.Comments)
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/machines", nil)
	listReq.AddCookie(techCookie)
	listRec := httptest.NewRecorder()
	handler.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /api/machines = %d", listRec.Code)
	}
	var listed []Machine
	_ = json.Unmarshal(listRec.Body.Bytes(), &listed)
	if len(listed) != 1 || listed[0].Comments != "Nursing station desk 3" {
		t.Fatalf("expected comment persisted in list, got %+v", listed)
	}

	logs, err := store.ListAuditLogs(context.Background(), 10, false, "MACHINE_COMMENTS_UPDATED")
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 MACHINE_COMMENTS_UPDATED audit log, got len=%d err=%v", len(logs), err)
	}

	// 3. Clearing comments succeeds.
	clearReq := httptest.NewRequest(http.MethodPut, "/api/machines/"+mid+"/comments", strings.NewReader(`{"comments":"   "}`))
	clearReq.AddCookie(techCookie)
	clearRec := httptest.NewRecorder()
	handler.ServeHTTP(clearRec, clearReq)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("expected 200 clearing comments, got %d", clearRec.Code)
	}
	_ = json.Unmarshal(clearRec.Body.Bytes(), &updated)
	if updated.Comments != "" {
		t.Fatalf("expected empty cleared comment, got %q", updated.Comments)
	}

	// 4. Unknown machine returns 404.
	missingReq := httptest.NewRequest(http.MethodPut, "/api/machines/nonexistent-id/comments", strings.NewReader(`{"comments":"Hi"}`))
	missingReq.AddCookie(techCookie)
	missingRec := httptest.NewRecorder()
	handler.ServeHTTP(missingRec, missingReq)
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown machine, got %d", missingRec.Code)
	}

	// 5. > 2000 characters returns 400.
	longBody, _ := json.Marshal(map[string]string{"comments": strings.Repeat("a", 2001)})
	longReq := httptest.NewRequest(http.MethodPut, "/api/machines/"+mid+"/comments", bytes.NewReader(longBody))
	longReq.AddCookie(techCookie)
	longRec := httptest.NewRecorder()
	handler.ServeHTTP(longRec, longReq)
	if longRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized comment, got %d", longRec.Code)
	}
}
