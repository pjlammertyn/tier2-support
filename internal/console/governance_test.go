package console

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tier2-support/internal/protocol"
)

func installTestAgentCA(t *testing.T, srv *Server) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Tier2 Governance Test Agent CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	srv.SetAgentCA(caCert, caKey)
}

func doJSONReq(t *testing.T, handler http.Handler, method, path string, cookie *http.Cookie, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		buf = bytes.NewReader(raw)
	} else {
		buf = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestGovernancePoliciesCRUDAndEnforcement(t *testing.T) {
	srv, store, _ := newTestServer(t)
	handler := srv.Handler()
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	// Technician cannot mutate policies.
	rec := doJSONReq(t, handler, http.MethodPut, "/api/policies", techCookie, Policy{
		ID:                    "global",
		ConsentTimeoutSeconds: 45,
		MaxSessionMinutes:     60,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for technician PUT /api/policies, got %d", rec.Code)
	}

	// Invalid regex is rejected.
	rec = doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		GroupName:             "Finance",
		ConsentTimeoutSeconds: 30,
		MaxSessionMinutes:     45,
		RequireTicketRegex:    "[unclosed",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid regex, got %d: %s", rec.Code, rec.Body.String())
	}

	// Upsert group override policy for Finance.
	rec = doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		Name:                         "Finance Strict Policy",
		GroupName:                    "Finance",
		ConsentTimeoutSeconds:        20,
		MaxSessionMinutes:            15,
		AllowUnattendedSystemFallback: false,
		RequireTicketRegex:           `^INC-[0-9]+$`,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid policy upsert, got %d: %s", rec.Code, rec.Body.String())
	}
	var saved Policy
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}

	// List policies returns both global and Finance override.
	rec = doJSONReq(t, handler, http.MethodGet, "/api/policies", techCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 GET /api/policies, got %d", rec.Code)
	}
	var list []Policy
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) < 2 {
		t.Fatalf("expected at least 2 policies, got %d", len(list))
	}

	// Global policy cannot be deleted.
	rec = doJSONReq(t, handler, http.MethodDelete, "/api/policies/global", adminCookie, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting global policy, got %d", rec.Code)
	}

	// Seed approved Finance machine and verify effective policy + ticket regex enforcement.
	m, err := store.UpsertEnrolledMachine(t.Context(), Machine{
		ID:              protocol.NewUUID(),
		HardwareUUID:    "uuid-fin-1",
		Hostname:        "FIN-WS-01",
		LANIP:           "10.0.10.10",
		OSVersion:       "Windows 11",
		CertFingerprint: "fp-fin-1",
		ApprovalStatus:  "approved",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	if _, err := store.UpdateMachineMetadata(t.Context(), m.ID, "Finance", "vip", "CFO desk"); err != nil {
		t.Fatalf("UpdateMachineMetadata: %v", err)
	}

	eff, effErr := store.GetEffectivePolicy(t.Context(), "Finance")
	if effErr != nil {
		t.Fatalf("GetEffectivePolicy(Finance): %v", effErr)
	}
	if eff.ConsentTimeoutSeconds != 20 || eff.MaxSessionMinutes != 15 || eff.AllowUnattendedSystemFallback {
		t.Fatalf("unexpected effective Finance policy: %+v", eff)
	}

	// Bad ticket fails ERR_TICKET_FORMAT (400).
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/sessions/start", techCookie, map[string]string{
		"ticket_ref": "bad-ticket",
		"mode":       "attended",
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ERR_TICKET_FORMAT") {
		t.Fatalf("expected 400 ERR_TICKET_FORMAT, got %d: %s", rec.Code, rec.Body.String())
	}

	// Matching ticket passes regex check and hits offline check (409 ERR_AGENT_OFFLINE).
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/sessions/start", techCookie, map[string]string{
		"ticket_ref": "INC-4242",
		"mode":       "attended",
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ERR_AGENT_OFFLINE") {
		t.Fatalf("expected 409 ERR_AGENT_OFFLINE after passing regex, got %d: %s", rec.Code, rec.Body.String())
	}

	// Delete group override policy succeeds.
	rec = doJSONReq(t, handler, http.MethodDelete, "/api/policies/"+saved.ID, adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting group policy, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestGovernanceEnrollmentApprovalRevokeDeleteAndAudit(t *testing.T) {
	srv, store, _ := newTestServer(t)
	installTestAgentCA(t, srv)
	handler := srv.Handler()
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	// Enable RequireEnrollmentApproval in global policy.
	rec := doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		ID:                            "global",
		Name:                          "Global Default Policy",
		ConsentTimeoutSeconds:         45,
		MaxSessionMinutes:             60,
		AllowUnattendedSystemFallback: true,
		RequireEnrollmentApproval:     true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable require_enrollment_approval: %d %s", rec.Code, rec.Body.String())
	}

	// Enroll endpoint via CSR.
	agKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "KIOSK-01"},
	}, agKey)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	enrollBody, _ := json.Marshal(enrollRequest{
		HardwareUUID: "uuid-kiosk-01",
		Hostname:     "KIOSK-01",
		OSVersion:    "Windows 11",
		CSRPEM:       string(csrPEM),
	})
	enrollReq := httptest.NewRequest(http.MethodPost, "/api/enroll", bytes.NewReader(enrollBody))
	enrollReq.Header.Set("X-Enrollment-Key", "enroll-secret-123")
	enrollRec := httptest.NewRecorder()
	handler.ServeHTTP(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 from /api/enroll, got %d: %s", enrollRec.Code, enrollRec.Body.String())
	}
	var enrollOut map[string]string
	_ = json.Unmarshal(enrollRec.Body.Bytes(), &enrollOut)
	machineID := enrollOut["machine_id"]
	stored, err := store.GetMachine(t.Context(), machineID)
	if err != nil || stored.ApprovalStatus != "pending" {
		t.Fatalf("expected pending approval_status in store after enroll, got %+v err=%v", stored, err)
	}

	// Pending device cannot start a support session.
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+machineID+"/sessions/start", techCookie, map[string]string{
		"ticket_ref": "INC-200",
		"mode":       "attended",
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "ERR_DEVICE_NOT_APPROVED") {
		t.Fatalf("expected 403 ERR_DEVICE_NOT_APPROVED for pending device, got %d: %s", rec.Code, rec.Body.String())
	}

	// Technician cannot approve; Admin approves.
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+machineID+"/approve", techCookie, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for technician approve, got %d", rec.Code)
	}
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+machineID+"/approve", adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin approve, got %d: %s", rec.Code, rec.Body.String())
	}
	var approved Machine
	_ = json.Unmarshal(rec.Body.Bytes(), &approved)
	if approved.ApprovalStatus != "approved" {
		t.Fatalf("expected approved status, got %q", approved.ApprovalStatus)
	}

	// Admin revokes device; session start is blocked again.
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+machineID+"/revoke", adminCookie, map[string]string{
		"reason": "compromised",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+machineID+"/sessions/start", techCookie, map[string]string{
		"ticket_ref": "INC-201",
		"mode":       "attended",
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "ERR_DEVICE_NOT_APPROVED") {
		t.Fatalf("expected 403 ERR_DEVICE_NOT_APPROVED for revoked device, got %d: %s", rec.Code, rec.Body.String())
	}

	// Admin deletes device while audit chain remains intact.
	rec = doJSONReq(t, handler, http.MethodDelete, "/api/machines/"+machineID, adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := store.GetMachine(t.Context(), machineID); err == nil {
		t.Fatalf("expected machine %s to be deleted", machineID)
	}

	verifyRes, err := store.VerifyAuditChain(t.Context())
	if err != nil || !verifyRes.Valid || verifyRes.VerifiedRows < 3 {
		t.Fatalf("expected intact audit chain after machine delete, got %+v err=%v", verifyRes, err)
	}
}

func TestGovernanceMetadataAndGroups(t *testing.T) {
	srv, store, _ := newTestServer(t)
	handler := srv.Handler()
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)

	m, err := store.UpsertEnrolledMachine(t.Context(), Machine{
		ID:              protocol.NewUUID(),
		HardwareUUID:    "uuid-grp-1",
		Hostname:        "NURSE-PC-01",
		LANIP:           "10.0.20.11",
		OSVersion:       "Windows 11",
		CertFingerprint: "fp-grp-1",
		ApprovalStatus:  "approved",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}

	// Technician cannot change policy group.
	rec := doJSONReq(t, handler, http.MethodPut, "/api/machines/"+m.ID+"/metadata", techCookie, map[string]string{
		"group_name": "Ward A",
		"tags":       "kiosk,critical",
		"comments":   "Station 1",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for technician changing group_name, got %d: %s", rec.Code, rec.Body.String())
	}

	// Admin updates device policy group and metadata.
	rec = doJSONReq(t, handler, http.MethodPut, "/api/machines/"+m.ID+"/metadata", adminCookie, map[string]string{
		"group_name": "Ward A",
		"tags":       "kiosk,critical",
		"comments":   "Station 1",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT metadata failed: %d %s", rec.Code, rec.Body.String())
	}
	var updated Machine
	_ = json.Unmarshal(rec.Body.Bytes(), &updated)
	if updated.GroupName != "Ward A" || updated.Tags != "kiosk,critical" || updated.Comments != "Station 1" {
		t.Fatalf("unexpected updated metadata: %+v", updated)
	}

	// Create group policy for Ward A so rename tests policy migration too.
	_ = doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		Name:                  "Ward A Policy",
		GroupName:             "Ward A",
		ConsentTimeoutSeconds: 30,
		MaxSessionMinutes:     30,
	})

	rec = doJSONReq(t, handler, http.MethodGet, "/api/groups", techCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/groups failed: %d", rec.Code)
	}
	var groups []DeviceGroupSummary
	_ = json.Unmarshal(rec.Body.Bytes(), &groups)
	foundWard := false
	for _, g := range groups {
		if g.Name == "Ward A" && g.TotalDevices == 1 && g.HasPolicyOverride {
			foundWard = true
		}
	}
	if !foundWard {
		t.Fatalf("expected Ward A group summary with policy override, got %+v", groups)
	}

	// Rename group as admin.
	rec = doJSONReq(t, handler, http.MethodPost, "/api/groups/rename", adminCookie, map[string]string{
		"old_name": "Ward A",
		"new_name": "Ward B",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/groups/rename failed: %d %s", rec.Code, rec.Body.String())
	}
	reloaded, err := store.GetMachine(t.Context(), m.ID)
	if err != nil || reloaded.GroupName != "Ward B" {
		t.Fatalf("expected machine group renamed to Ward B, got %+v err=%v", reloaded, err)
	}
	eff, effErr := store.GetEffectivePolicy(t.Context(), "Ward B")
	if effErr != nil {
		t.Fatalf("GetEffectivePolicy(Ward B): %v", effErr)
	}
	if eff.ConsentTimeoutSeconds != 30 || eff.MaxSessionMinutes != 30 {
		t.Fatalf("expected group policy renamed to Ward B, got %+v", eff)
	}
}

func TestGovernanceAccessOverviewSessionRevokeAndTOTPReset(t *testing.T) {
	srv, store, _ := newTestServer(t)
	handler := srv.Handler()
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	// Seed a user_totp row directly to confirm secret_b32 is never returned.
	if _, err := store.db.Exec(
		`INSERT INTO user_totp (username, secret_b32, confirmed, created_at) VALUES (?, ?, 1, ?)`,
		"alice.tech", "JBSWY3DPEHPK3PXP", time.Now().UTC(),
	); err != nil {
		t.Fatalf("insert user_totp: %v", err)
	}

	// Technician forbidden.
	rec := doJSONReq(t, handler, http.MethodGet, "/api/access/overview", techCookie, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for technician GET /api/access/overview, got %d", rec.Code)
	}

	// Admin succeeds and response omits secret_b32.
	rec = doJSONReq(t, handler, http.MethodGet, "/api/access/overview", adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 GET /api/access/overview, got %d: %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	if strings.Contains(raw, "JBSWY3DPEHPK3PXP") || strings.Contains(raw, "secret_b32") {
		t.Fatalf("access overview leaked secret_b32 material: %s", raw)
	}
	var overview AccessOverview
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if len(overview.ActiveSessions) < 2 || len(overview.TOTPEnrollments) != 1 {
		t.Fatalf("unexpected overview counts: sessions=%d totp=%d", len(overview.ActiveSessions), len(overview.TOTPEnrollments))
	}

	// Revoke tech1 session.
	var techSessID string
	for _, s := range overview.ActiveSessions {
		if s.Subject == "tech1" {
			techSessID = s.ID
			break
		}
	}
	if techSessID == "" {
		t.Fatalf("tech1 session missing in overview")
	}
	rec = doJSONReq(t, handler, http.MethodDelete, "/api/access/sessions/"+techSessID, adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking session, got %d: %s", rec.Code, rec.Body.String())
	}

	// Reset TOTP for alice.tech.
	rec = doJSONReq(t, handler, http.MethodDelete, "/api/access/totp/alice.tech", adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 resetting TOTP, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestGovernanceDiagnosticsAndDeployment(t *testing.T) {
	srv, _, _ := newTestServer(t)
	installTestAgentCA(t, srv)
	handler := srv.Handler()
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	auditorCookie := issueCookieForTest(t, srv, "aud1", RoleAuditor)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	// Diagnostics RBAC: tech forbidden, auditor + admin allowed.
	if rec := doJSONReq(t, handler, http.MethodGet, "/api/diagnostics", techCookie, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tech GET /api/diagnostics, got %d", rec.Code)
	}
	if rec := doJSONReq(t, handler, http.MethodGet, "/api/diagnostics", auditorCookie, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for auditor GET /api/diagnostics, got %d", rec.Code)
	}
	rec := doJSONReq(t, handler, http.MethodGet, "/api/diagnostics", adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin GET /api/diagnostics, got %d", rec.Code)
	}
	var diag DiagnosticsReport
	if err := json.Unmarshal(rec.Body.Bytes(), &diag); err != nil {
		t.Fatalf("unmarshal diagnostics: %v", err)
	}
	if !diag.AgentCAConfigured || len(diag.Checks) < 5 {
		t.Fatalf("unexpected diagnostics report: %+v", diag)
	}

	// Deployment info & public CA download.
	if rec := doJSONReq(t, handler, http.MethodGet, "/api/deployment/info", techCookie, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tech GET /api/deployment/info, got %d", rec.Code)
	}
	rec = doJSONReq(t, handler, http.MethodGet, "/api/deployment/info", adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 GET /api/deployment/info, got %d: %s", rec.Code, rec.Body.String())
	}
	var dep DeploymentInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &dep); err != nil {
		t.Fatalf("unmarshal deployment info: %v", err)
	}
	if !dep.AgentCAConfigured || dep.AgentCASubject != "Tier2 Governance Test Agent CA" {
		t.Fatalf("unexpected deployment info: %+v", dep)
	}

	rec = doJSONReq(t, handler, http.MethodGet, "/api/deployment/ca.crt", adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 GET /api/deployment/ca.crt, got %d", rec.Code)
	}
	caPEM := rec.Body.String()
	if !strings.Contains(caPEM, "BEGIN CERTIFICATE") || strings.Contains(caPEM, "PRIVATE KEY") {
		t.Fatalf("unexpected CA cert response: %s", caPEM)
	}
}

func makeSelfSignedClientCertForTest(t *testing.T, cn string) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	sum := sha256.Sum256(der)
	return cert, hex.EncodeToString(sum[:])
}

func TestHandleAgentWSRejectsPendingRevokedAndUnknownApproval(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()
	ctx := t.Context()

	unknownCert, _ := makeSelfSignedClientCertForTest(t, "UNKNOWN-PC")
	pendingCert, pendingFP := makeSelfSignedClientCertForTest(t, "PENDING-PC")
	revokedCert, revokedFP := makeSelfSignedClientCertForTest(t, "REVOKED-PC")
	weirdCert, weirdFP := makeSelfSignedClientCertForTest(t, "WEIRD-PC")
	approvedCert, approvedFP := makeSelfSignedClientCertForTest(t, "APPROVED-PC")

	pendingM, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID: protocol.NewUUID(), HardwareUUID: "hw-pend", Hostname: "PENDING-PC", CertFingerprint: pendingFP, ApprovalStatus: "pending", AutoUpdate: true,
	})
	if err != nil {
		t.Fatalf("seed pending: %v", err)
	}
	revokedM, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID: protocol.NewUUID(), HardwareUUID: "hw-rev", Hostname: "REVOKED-PC", CertFingerprint: revokedFP, ApprovalStatus: "revoked",
	})
	if err != nil {
		t.Fatalf("seed revoked: %v", err)
	}
	weirdM, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID: protocol.NewUUID(), HardwareUUID: "hw-weird", Hostname: "WEIRD-PC", CertFingerprint: weirdFP, ApprovalStatus: "approved",
	})
	if err != nil {
		t.Fatalf("seed weird: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE machines SET approval_status = 'quarantined' WHERE id = ?", weirdM.ID); err != nil {
		t.Fatalf("set quarantined status: %v", err)
	}
	approvedM, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID: protocol.NewUUID(), HardwareUUID: "hw-appr", Hostname: "APPROVED-PC", CertFingerprint: approvedFP, ApprovalStatus: "approved",
	})
	if err != nil {
		t.Fatalf("seed approved: %v", err)
	}

	cases := []struct {
		name        string
		cert        *x509.Certificate
		machineID   string
		wantCode    int
		wantErrCode string
	}{
		{name: "unknown fingerprint", cert: unknownCert, wantCode: http.StatusForbidden, wantErrCode: "ERR_UNKNOWN_AGENT"},
		{name: "pending approval", cert: pendingCert, machineID: pendingM.ID, wantCode: http.StatusForbidden, wantErrCode: "ERR_DEVICE_PENDING_APPROVAL"},
		{name: "revoked approval", cert: revokedCert, machineID: revokedM.ID, wantCode: http.StatusForbidden, wantErrCode: "ERR_DEVICE_REVOKED"},
		{name: "unknown approval status", cert: weirdCert, machineID: weirdM.ID, wantCode: http.StatusForbidden, wantErrCode: "ERR_DEVICE_NOT_APPROVED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/ws/agent", nil)
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{tc.cert}}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode || !strings.Contains(rec.Body.String(), tc.wantErrCode) {
				t.Fatalf("expected %d %s, got %d: %s", tc.wantCode, tc.wantErrCode, rec.Code, rec.Body.String())
			}
			if tc.machineID != "" && hub.IsConnected(tc.machineID) {
				t.Fatalf("machine %s must not be admitted to hub", tc.machineID)
			}
		})
	}

	// Verify pending rejection was audited.
	logs, err := store.ListAuditLogs(ctx, 20, false, "AUTH_FAIL")
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	sawPendingAudit := false
	for _, l := range logs {
		if l.MachineID == pendingM.ID && strings.Contains(l.MetadataJSON, "device_pending_approval") {
			sawPendingAudit = true
		}
	}
	if !sawPendingAudit {
		t.Fatalf("expected AUTH_FAIL audit entry with device_pending_approval for %s", pendingM.ID)
	}

	// Approved device passes the mTLS + approval gate (fails only because httptest request is not a WS upgrade).
	okReq := httptest.NewRequest(http.MethodGet, "/ws/agent", nil)
	okReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{approvedCert}}
	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	if okRec.Code == http.StatusForbidden || okRec.Code == http.StatusUnauthorized {
		t.Fatalf("expected approved machine %s to pass approval gate, got %d: %s", approvedM.ID, okRec.Code, okRec.Body.String())
	}

	// CheckAutoUpdate must not send DEPLOY_UPDATE to a pending machine.
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO releases (id, component, version, channel, sha256, signer_thumbprint, file_path, file_size_bytes, is_target, uploaded_by)
		VALUES ('rel-pend-1', 'tier2-agent', '9.9.9', 'stable', 'deadbeef', 'thumb', '/tmp/none', 1, 1, 'adm1')`); err != nil {
		t.Fatalf("insert target release: %v", err)
	}
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	hub.mu.Lock()
	hub.agents[pendingM.ID] = &agentConn{machineID: pendingM.ID, ctrl: c1}
	hub.mu.Unlock()
	defer func() {
		hub.mu.Lock()
		delete(hub.agents, pendingM.ID)
		hub.mu.Unlock()
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.releases.CheckAutoUpdate(ctx, pendingM.ID, protocol.HeartbeatEvent{AgentVersion: "1.0.0"})
	}()
	_ = c2.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	buf := make([]byte, 16)
	if n, err := c2.Read(buf); err == nil && n > 0 {
		t.Fatalf("CheckAutoUpdate must not dispatch DEPLOY_UPDATE to pending machine, read %d bytes", n)
	}
	<-done
}
