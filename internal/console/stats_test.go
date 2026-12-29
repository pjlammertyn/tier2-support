package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestStatsEndpointAndAggregation(t *testing.T) {
	srv, store, _ := newTestServer(t)
	ctx := t.Context()

	m1, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID:              "stat-m1",
		HardwareUUID:    "hw-stat-1",
		Hostname:        "WS-STATS-01",
		LANIP:           "10.0.1.10",
		OSVersion:       "Microsoft Windows 11 Pro",
		AgentVersion:    "1.2.0",
		CertFingerprint: "fp-stat-1",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine m1: %v", err)
	}
	if err := store.UpdateMachineHeartbeat(ctx, m1.ID, "WS-STATS-01", "10.0.1.10", "Microsoft Windows 11 Pro", "1.2.0", "1.2.1", `AZO\alice`, "active", false, true); err != nil {
		t.Fatalf("UpdateMachineHeartbeat m1: %v", err)
	}

	m2, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID:              "stat-m2",
		HardwareUUID:    "hw-stat-2",
		Hostname:        "SRV-STATS-02",
		LANIP:           "10.0.1.20",
		OSVersion:       "Microsoft Windows Server 2022",
		AgentVersion:    "1.1.0",
		CertFingerprint: "fp-stat-2",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine m2: %v", err)
	}
	_, _ = store.db.ExecContext(ctx, "UPDATE machines SET unattended_predefined = 1, integrity_ok = 0 WHERE id = ?", m2.ID)

	now := time.Now().UTC()
	yesterday := now.Add(-24 * time.Hour)

	// Insert 1 active attended session today + 1 ended unattended session yesterday.
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Alice Tech', 'oidc', 'INC-10', 'help', 'attended', 'granted', 'active', 'SECRET_TOK_1', 'SECRET_HMAC_1', ?, ?)`,
		"sess-stat-1", m1.ID, now, now.Add(time.Hour),
	); err != nil {
		t.Fatalf("insert session 1: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, started_at, expires_at, ended_at, end_reason)
		VALUES (?, ?, 'tech2', 'Bob Tech', 'ad', 'CHG-22', 'patch', 'unattended', 'granted', 'ended', ?, ?, ?, 'done')`,
		"sess-stat-2", m2.ID, yesterday, yesterday.Add(time.Hour), yesterday.Add(15*time.Minute),
	); err != nil {
		t.Fatalf("insert session 2: %v", err)
	}

	// Insert 1 active approved grant and 1 pending grant.
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO unattended_grants (id, machine_id, requested_by_id, requested_by_name, ticket_ref, reason, proposed_start, proposed_end, approved_end, status, requested_at)
		VALUES ('grant-stat-1', ?, 'tech1', 'Alice', 'INC-11', 'maint', ?, ?, ?, 'approved', ?)`,
		m1.ID, now, now.Add(2*time.Hour), now.Add(2*time.Hour), now,
	); err != nil {
		t.Fatalf("insert grant 1: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO unattended_grants (id, machine_id, requested_by_id, requested_by_name, ticket_ref, reason, proposed_start, proposed_end, status, requested_at)
		VALUES ('grant-stat-2', ?, 'tech2', 'Bob', 'INC-12', 'maint', ?, ?, 'pending_user_approval', ?)`,
		m1.ID, now, now.Add(2*time.Hour), now,
	); err != nil {
		t.Fatalf("insert grant 2: %v", err)
	}

	if _, err := store.AppendAudit(ctx, m2.ID, "agent", "INTEGRITY_VIOLATION", m2.ID, "", map[string]string{"code": "TEST"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/stats?days=14", nil)
	req.AddCookie(issueCookieForTest(t, srv, "tech@azo.lan", RoleTechnician))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/stats status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	if strings.Contains(body, "SECRET_TOK_1") || strings.Contains(body, "SECRET_HMAC_1") {
		t.Fatalf("GET /api/stats leaked session secrets: %s", body)
	}

	var stats DashboardStats
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("Unmarshal stats: %v", err)
	}
	if stats.Days != 14 || len(stats.DailySessions) != 14 {
		t.Fatalf("expected 14 daily buckets, got days=%d len=%d", stats.Days, len(stats.DailySessions))
	}
	if stats.TotalDevices != 2 || stats.PredefinedUnattended != 1 || stats.IntegrityViolations != 1 {
		t.Fatalf("unexpected device KPIs: %+v", stats)
	}
	if stats.ActiveSessions != 1 || stats.SessionsInRange != 2 || stats.SessionsToday != 1 || stats.SessionsYesterday != 1 {
		t.Fatalf("unexpected session KPIs: %+v", stats)
	}
	if stats.ActiveGrants != 1 || stats.PendingGrants != 1 {
		t.Fatalf("unexpected grant KPIs: %+v", stats)
	}
	if stats.Alarms24h != 1 {
		t.Fatalf("Alarms24h = %d, want 1", stats.Alarms24h)
	}
	if len(stats.RecentSessions) != 2 {
		t.Fatalf("expected 2 recent sessions, got %d", len(stats.RecentSessions))
	}
}

func TestMachineDetailsEndpointAndRBAC(t *testing.T) {
	srv, store, _ := newTestServer(t)
	ctx := t.Context()

	m, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID:              "det-m1",
		HardwareUUID:    "hw-det-1",
		Hostname:        "CWICT-DET-1",
		LANIP:           "10.0.2.50",
		OSVersion:       "Windows 11",
		AgentVersion:    "1.2.5",
		CertFingerprint: "fp-det-1",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	now := time.Now().UTC()
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, ephemeral_token, started_at, expires_at)
		VALUES ('sess-det-1', ?, 'tech1', 'Tech One', 'oidc', 'INC-99', 'printer', 'attended', 'granted', 'active', 'TOP_SECRET_DET', ?, ?)`,
		m.ID, now, now.Add(time.Hour),
	); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	if _, err := store.AppendAudit(ctx, "admin1", RoleAdmin, "SESSION_STARTED", m.ID, "INC-99", map[string]string{"ok": "true"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}

	// Technician gets machine metadata & sessions, but NOT audit_logs.
	techReq := httptest.NewRequest(http.MethodGet, "/api/machines/"+m.ID+"/details", nil)
	techReq.AddCookie(issueCookieForTest(t, srv, "tech1", RoleTechnician))
	techRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(techRec, techReq)
	if techRec.Code != http.StatusOK {
		t.Fatalf("technician GET details status = %d, want 200", techRec.Code)
	}
	if strings.Contains(techRec.Body.String(), "TOP_SECRET_DET") {
		t.Fatalf("machine details leaked ephemeral token")
	}
	var techDetails MachineDetails
	if err := json.Unmarshal(techRec.Body.Bytes(), &techDetails); err != nil {
		t.Fatalf("Unmarshal techDetails: %v", err)
	}
	if techDetails.Machine.Hostname != "CWICT-DET-1" || len(techDetails.RecentSessions) != 1 || techDetails.ActiveSession == nil {
		t.Fatalf("unexpected techDetails payload: %+v", techDetails)
	}
	if len(techDetails.AuditLogs) != 0 {
		t.Fatalf("technician should not receive audit_logs, got %d", len(techDetails.AuditLogs))
	}

	// Admin receives audit_logs for the device.
	adminReq := httptest.NewRequest(http.MethodGet, "/api/machines/"+m.ID+"/details", nil)
	adminReq.AddCookie(issueCookieForTest(t, srv, "admin1", RoleAdmin))
	adminRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(adminRec, adminReq)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("admin GET details status = %d, want 200", adminRec.Code)
	}
	var adminDetails MachineDetails
	if err := json.Unmarshal(adminRec.Body.Bytes(), &adminDetails); err != nil {
		t.Fatalf("Unmarshal adminDetails: %v", err)
	}
	if len(adminDetails.AuditLogs) != 1 || adminDetails.AuditLogs[0].Action != "SESSION_STARTED" {
		t.Fatalf("expected 1 audit log for admin, got %+v", adminDetails.AuditLogs)
	}

	// Unknown machine returns 404.
	missingReq := httptest.NewRequest(http.MethodGet, "/api/machines/does-not-exist/details", nil)
	missingReq.AddCookie(issueCookieForTest(t, srv, "admin1", RoleAdmin))
	missingRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(missingRec, missingReq)
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("unknown machine details status = %d, want 404", missingRec.Code)
	}
}
