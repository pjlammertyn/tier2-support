package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

func seedTestMachine(t *testing.T, store *Store, hub *Hub, id string) Machine {
	t.Helper()
	m, err := store.UpsertEnrolledMachine(context.Background(), Machine{
		ID:              id,
		HardwareUUID:    "hw-" + id,
		Hostname:        "WIN-" + id,
		LANIP:           "10.0.10.25",
		OSVersion:       "Windows 11 Pro",
		CertFingerprint: "fp-" + id,
		SessionState:    "active",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	// Attach a pipe-backed agent connection so hub.SendCommand succeeds in tests.
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	go func() {
		for {
			if _, err := protocol.ReadFrame(c2); err != nil {
				return
			}
		}
	}()
	hub.mu.Lock()
	hub.agents[id] = &agentConn{machineID: id, ctrl: c1}
	hub.mu.Unlock()
	return m
}

func TestUnattendedGovernanceAndAntiSelfApproval(t *testing.T) {
	store := openTestStore(t)
	relay := NewRelay(store, "10.0.50.10", 3478)
	hub := NewHub(store, relay)
	um := NewUnattendedManager(config.UnattendedConfig{
		MaxUserWindowHours:         24,
		ApprovalTimeoutSeconds:     120,
		PostSessionCooldownSeconds: 30,
		RequireTicketRef:           true,
	}, store, hub, relay)
	hub.SetManagers(um, nil)

	ctx := context.Background()
	machine := seedTestMachine(t, store, hub, protocol.NewUUID())
	tech := &Identity{Subject: "tech1", Name: "Alice Tech", Role: RoleTechnician, Provider: "oidc"}
	admin := &Identity{Subject: "admin1", Name: "Bob Admin", Role: RoleAdmin, Provider: "oidc"}

	// 1. Predefined policy requires justification.
	if _, err := um.UpdatePredefinedPolicy(ctx, machine.ID, true, "", admin); err == nil {
		t.Fatal("expected error when enabling predefined policy without justification")
	}
	updated, err := um.UpdatePredefinedPolicy(ctx, machine.ID, true, "24/7 kiosk server", admin)
	if err != nil || !updated.UnattendedPredefined {
		t.Fatalf("expected predefined policy enabled, got %+v err=%v", updated, err)
	}
	// Disable predefined so we can test maintenance window authorization.
	updated, err = um.UpdatePredefinedPolicy(ctx, machine.ID, false, "switching to window-only", admin)
	if err != nil || updated.UnattendedPredefined {
		t.Fatalf("expected predefined policy disabled, got %+v err=%v", updated, err)
	}

	// 2. Gate 1: Active session blocks maintenance window request with ErrActiveSessionConflict.
	activeSessID := protocol.NewUUID()
	_, err = store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Alice', 'oidc', 'INC-1', 'attended', 'granted', 'active', ?, ?)`,
		activeSessID, machine.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	)
	if err != nil {
		t.Fatalf("insert active session: %v", err)
	}

	start := time.Now().UTC().Add(-1 * time.Minute)
	end := time.Now().UTC().Add(2 * time.Hour)
	_, err = um.RequestMaintenanceWindow(ctx, machine.ID, "INC-200", "Night patching", start, end, tech)
	if !errors.Is(err, ErrActiveSessionConflict) {
		t.Fatalf("expected ErrActiveSessionConflict during active session, got %v", err)
	}

	// End session within cooldown -> Gate 1 must still reject.
	_, _ = store.db.ExecContext(ctx, "UPDATE sessions SET status = 'ended', ended_at = ? WHERE id = ?", time.Now().UTC(), activeSessID)
	_, err = um.RequestMaintenanceWindow(ctx, machine.ID, "INC-200", "Night patching", start, end, tech)
	if !errors.Is(err, ErrActiveSessionConflict) {
		t.Fatalf("expected ErrActiveSessionConflict during cooldown, got %v", err)
	}

	// Move started_at and ended_at past cooldown -> Gate 1 allows request.
	_, _ = store.db.ExecContext(ctx, "UPDATE sessions SET started_at = ?, ended_at = ? WHERE id = ?", time.Now().UTC().Add(-5*time.Minute), time.Now().UTC().Add(-2*time.Minute), activeSessID)
	grant, err := um.RequestMaintenanceWindow(ctx, machine.ID, "INC-200", "Night patching", start, end, tech)
	if err != nil || grant.Status != "pending_user_approval" {
		t.Fatalf("expected pending_user_approval grant, got %+v err=%v", grant, err)
	}

	// 3. User approves with adjusted end time -> persists user_adjusted=true and authorizes unattended start with clamped expires_at.
	adjEnd := time.Now().UTC().Add(15 * time.Minute)
	err = um.HandleApprovalResult(ctx, machine.ID, protocol.UnattendedApprovalResultEvent{
		GrantID:        grant.ID,
		Granted:        true,
		ApprovedByUser: `CORP\jdoe`,
		ApprovedStart:  &start,
		ApprovedEnd:    &adjEnd,
		UserAdjusted:   true,
	})
	if err != nil {
		t.Fatalf("HandleApprovalResult: %v", err)
	}

	approved, err := um.GetGrant(ctx, grant.ID)
	if err != nil || approved.Status != "approved" || !approved.UserAdjusted {
		t.Fatalf("expected approved user-adjusted grant, got %+v err=%v", approved, err)
	}

	gid, source, approver, clamped, err := um.AuthorizeUnattendedStart(ctx, updated, time.Now().UTC().Add(60*time.Minute))
	if err != nil || gid != grant.ID || source != "maintenance_window" || approver != `CORP\jdoe` || !clamped.Equal(adjEnd.UTC()) {
		t.Fatalf("unexpected AuthorizeUnattendedStart: gid=%q src=%q approver=%q clamped=%v err=%v", gid, source, approver, clamped, err)
	}

	// 4. Gate 2: Overlapping session injected while another grant is pending triggers UNATTENDED_SELF_APPROVAL_BLOCKED.
	grant2, err := um.RequestMaintenanceWindow(ctx, machine.ID, "INC-201", "Follow-up", start, end, tech)
	if err != nil {
		t.Fatalf("RequestMaintenanceWindow 2: %v", err)
	}
	_, _ = store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Alice', 'oidc', 'INC-202', 'attended', 'granted', 'active', ?, ?)`,
		protocol.NewUUID(), machine.ID, time.Now().UTC(), time.Now().UTC().Add(10*time.Minute),
	)
	err = um.HandleApprovalResult(ctx, machine.ID, protocol.UnattendedApprovalResultEvent{
		GrantID:        grant2.ID,
		Granted:        true,
		ApprovedByUser: `CORP\jdoe`,
		ApprovedStart:  &start,
		ApprovedEnd:    &end,
	})
	if !errors.Is(err, ErrActiveSessionConflict) {
		t.Fatalf("expected Gate 2 ErrActiveSessionConflict, got %v", err)
	}
	blocked, _ := um.GetGrant(ctx, grant2.ID)
	if blocked.Status != "blocked_conflict" {
		t.Fatalf("expected blocked_conflict status, got %q", blocked.Status)
	}

	logs, err := store.ListAuditLogs(ctx, 20, true, "UNATTENDED_SELF_APPROVAL_BLOCKED")
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected UNATTENDED_SELF_APPROVAL_BLOCKED audit entry, got %d err=%v", len(logs), err)
	}
}

func TestUnattendedRequestRequiresTicketOrReason(t *testing.T) {
	store := openTestStore(t)
	relay := NewRelay(store, "10.0.50.10", 3478)
	hub := NewHub(store, relay)
	um := NewUnattendedManager(config.UnattendedConfig{
		MaxUserWindowHours:         24,
		ApprovalTimeoutSeconds:     120,
		PostSessionCooldownSeconds: 0,
		RequireTicketRef:           true,
	}, store, hub, relay)
	hub.SetManagers(um, nil)

	ctx := context.Background()
	machine := seedTestMachine(t, store, hub, protocol.NewUUID())
	tech := &Identity{Subject: "tech1", Name: "Alice Tech", Role: RoleTechnician, Provider: "oidc"}
	start := time.Now().UTC().Add(1 * time.Minute)
	end := start.Add(1 * time.Hour)

	if _, err := um.RequestMaintenanceWindow(ctx, machine.ID, "", "   ", start, end, tech); err == nil {
		t.Fatal("expected error when both ticket_ref and reason are empty")
	}

	// With RequireTicketRef=true, empty ticket_ref must be rejected even when reason is provided.
	if _, err := um.RequestMaintenanceWindow(ctx, machine.ID, "", "After-hours BIOS update", start, end, tech); err == nil {
		t.Fatal("expected error when RequireTicketRef=true and ticket_ref is empty")
	}

	gTicket, err := um.RequestMaintenanceWindow(ctx, machine.ID, "INC-300", "", start, end, tech)
	if err != nil || gTicket.TicketRef != "INC-300" || gTicket.Reason != "" {
		t.Fatalf("expected ticket-only grant, got %+v err=%v", gTicket, err)
	}

	// With RequireTicketRef=false, reason-only grants are allowed.
	umOptional := NewUnattendedManager(config.UnattendedConfig{
		MaxUserWindowHours:         24,
		ApprovalTimeoutSeconds:     120,
		PostSessionCooldownSeconds: 0,
		RequireTicketRef:           false,
	}, store, hub, relay)
	gReason, err := umOptional.RequestMaintenanceWindow(ctx, machine.ID, "", "After-hours BIOS update", start, end, tech)
	if err != nil || gReason.TicketRef != "" || gReason.Reason != "After-hours BIOS update" {
		t.Fatalf("expected reason-only grant, got %+v err=%v", gReason, err)
	}

	gBoth, err := um.RequestMaintenanceWindow(ctx, machine.ID, "INC-301", "Patch verification", start, end, tech)
	if err != nil || gBoth.TicketRef != "INC-301" || gBoth.Reason != "Patch verification" {
		t.Fatalf("expected ticket+reason grant, got %+v err=%v", gBoth, err)
	}
}

func TestStopApprovedUnattendedSessionRevokesGrant(t *testing.T) {
	srv, store, hub := newTestServer(t)
	um := srv.unattended
	ctx := context.Background()

	m1 := seedTestMachine(t, store, hub, protocol.NewUUID())
	m2 := seedTestMachine(t, store, hub, protocol.NewUUID())
	m3 := seedTestMachine(t, store, hub, protocol.NewUUID())
	tech := &Identity{Subject: "tech1", Name: "Alice Tech", Role: RoleTechnician, Provider: "oidc"}
	admin := &Identity{Subject: "admin1", Name: "Bob Admin", Role: RoleAdmin, Provider: "oidc"}

	uiSend := make(chan []byte, 32)
	hub.mu.Lock()
	hub.uiClients["test-ui-unatt-stop"] = &uiClient{id: "test-ui-unatt-stop", role: RoleTechnician, send: uiSend}
	hub.mu.Unlock()
	t.Cleanup(func() {
		hub.mu.Lock()
		delete(hub.uiClients, "test-ui-unatt-stop")
		hub.mu.Unlock()
	})

	createApprovedGrant := func(machineID, ticket string) UnattendedGrant {
		t.Helper()
		now := time.Now().UTC()
		start := now.Add(-1 * time.Minute)
		end := now.Add(2 * time.Hour)
		g, err := um.RequestMaintenanceWindow(ctx, machineID, ticket, "Maintenance", start, end, tech)
		if err != nil {
			t.Fatalf("RequestMaintenanceWindow(%s): %v", ticket, err)
		}
		if err := um.HandleApprovalResult(ctx, machineID, protocol.UnattendedApprovalResultEvent{
			GrantID:        g.ID,
			Granted:        true,
			ApprovedByUser: `CORP\jdoe`,
			ApprovedStart:  &start,
			ApprovedEnd:    &end,
		}); err != nil {
			t.Fatalf("HandleApprovalResult(%s): %v", ticket, err)
		}
		// Clear request/approval UI events before exercising the stop path.
		for len(uiSend) > 0 {
			<-uiSend
		}
		return g
	}

	insertGrantSession := func(machineID, grantID, status string, viewerConnected int) string {
		t.Helper()
		sid := protocol.NewUUID()
		now := time.Now().UTC()
		_, err := store.db.ExecContext(ctx, `
			INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, unattended_grant_id, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
			VALUES (?, ?, ?, ?, 'oidc', 'INC-STOP', 'Maintenance', 'unattended', ?, 'unattended_authorized', ?, ?, 'tok', 'key', ?, ?)`,
			sid, machineID, tech.Subject, tech.Name, grantID, status, viewerConnected, now, now.Add(time.Hour),
		)
		if err != nil {
			t.Fatalf("insert session: %v", err)
		}
		return sid
	}

	readEventOrder := func(grantID, sessionID string) []string {
		t.Helper()
		var order []string
		for len(uiSend) > 0 {
			raw := <-uiSend
			var ev UIEvent
			if err := json.Unmarshal(raw, &ev); err != nil {
				continue
			}
			b, _ := json.Marshal(ev.Payload)
			switch ev.Type {
			case "UNATTENDED_GRANT_UPDATED":
				var g UnattendedGrant
				if _ = json.Unmarshal(b, &g); g.ID == grantID && g.Status == "revoked" {
					order = append(order, ev.Type)
				}
			case "SESSION_UPDATED":
				var s Session
				if _ = json.Unmarshal(b, &s); s.ID == sessionID && s.Status == "ended" {
					order = append(order, ev.Type)
				}
			}
		}
		return order
	}

	// 1. Client-side stop (user_disconnected) revokes the approved grant and broadcasts grant update first.
	g1 := createApprovedGrant(m1.ID, "INC-STOP-1")
	s1 := insertGrantSession(m1.ID, g1.ID, "active", 0)
	hub.finalizeSession(ctx, s1, "user_disconnected")

	gotS1, err := hub.getSession(ctx, s1)
	if err != nil || gotS1.Status != "ended" {
		t.Fatalf("expected session %s ended, got %+v err=%v", s1, gotS1, err)
	}
	gotG1, err := um.GetGrant(ctx, g1.ID)
	if err != nil || gotG1.Status != "revoked" || gotG1.RevokedBy != "endpoint-user" || gotG1.RevokeReason != "user_disconnected" {
		t.Fatalf("expected grant %s revoked by endpoint-user/user_disconnected, got %+v err=%v", g1.ID, gotG1, err)
	}
	order1 := readEventOrder(g1.ID, s1)
	if len(order1) != 2 || order1[0] != "UNATTENDED_GRANT_UPDATED" || order1[1] != "SESSION_UPDATED" {
		t.Fatalf("expected [UNATTENDED_GRANT_UPDATED SESSION_UPDATED], got %v", order1)
	}

	// 2. Console Stop & Purge revokes the approved grant and broadcasts grant update first.
	g2 := createApprovedGrant(m2.ID, "INC-STOP-2")
	s2 := insertGrantSession(m2.ID, g2.ID, "active", 1)
	adminCookie := issueCookieForTest(t, srv, admin.Subject, admin.Role)
	req := httptest.NewRequest(http.MethodPost, "/api/machines/"+m2.ID+"/sessions/stop", bytes.NewReader([]byte(`{"session_id":"`+s2+`"}`)))
	req.AddCookie(adminCookie)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from stop endpoint, got %d: %s", rec.Code, rec.Body.String())
	}

	gotS2, err := hub.getSession(ctx, s2)
	if err != nil || gotS2.Status != "ended" {
		t.Fatalf("expected session %s ended, got %+v err=%v", s2, gotS2, err)
	}
	gotG2, err := um.GetGrant(ctx, g2.ID)
	if err != nil || gotG2.Status != "revoked" || gotG2.RevokedBy != admin.Subject {
		t.Fatalf("expected grant %s revoked by %s, got %+v err=%v", g2.ID, admin.Subject, gotG2, err)
	}
	order2 := readEventOrder(g2.ID, s2)
	if len(order2) != 2 || order2[0] != "UNATTENDED_GRANT_UPDATED" || order2[1] != "SESSION_UPDATED" {
		t.Fatalf("expected [UNATTENDED_GRANT_UPDATED SESSION_UPDATED], got %v", order2)
	}

	// 3. Startup failure preserves the approved grant so the technician can retry within the window.
	g3 := createApprovedGrant(m3.ID, "INC-STOP-3")
	s3 := insertGrantSession(m3.ID, g3.ID, "requested", 0)
	hub.finalizeSession(ctx, s3, "tailremote_start_failed")

	gotS3, err := hub.getSession(ctx, s3)
	if err != nil || gotS3.Status != "ended" {
		t.Fatalf("expected session %s ended, got %+v err=%v", s3, gotS3, err)
	}
	gotG3, err := um.GetGrant(ctx, g3.ID)
	if err != nil || gotG3.Status != "approved" {
		t.Fatalf("expected grant %s to remain approved after startup failure, got %+v err=%v", g3.ID, gotG3, err)
	}
}

func TestUnattendedApprovingUserGuard(t *testing.T) {
	store := openTestStore(t)
	relay := NewRelay(store, "10.0.50.10", 3478)
	hub := NewHub(store, relay)
	um := NewUnattendedManager(config.UnattendedConfig{
		MaxUserWindowHours:         24,
		ApprovalTimeoutSeconds:     120,
		PostSessionCooldownSeconds: 0,
	}, store, hub, relay)
	hub.SetManagers(um, nil)

	ctx := context.Background()
	machine := seedTestMachine(t, store, hub, protocol.NewUUID())
	tech := &Identity{Subject: "tech1", Name: "Alice Tech", Role: RoleTechnician, Provider: "oidc"}
	start := time.Now().UTC().Add(-1 * time.Minute)
	end := time.Now().UTC().Add(2 * time.Hour)

	grant, err := um.RequestMaintenanceWindow(ctx, machine.ID, "INC-GUARD-1", "Overnight patching", start, end, tech)
	if err != nil {
		t.Fatalf("RequestMaintenanceWindow: %v", err)
	}
	if err := um.HandleApprovalResult(ctx, machine.ID, protocol.UnattendedApprovalResultEvent{
		GrantID:        grant.ID,
		Granted:        true,
		ApprovedByUser: `CORP\jdoe`,
		ApprovedStart:  &start,
		ApprovedEnd:    &end,
	}); err != nil {
		t.Fatalf("HandleApprovalResult: %v", err)
	}

	allowed := []struct {
		user  string
		state string
	}{
		{`CORP\jdoe`, "active"},
		{`CORP\jdoe`, "locked"},
		{`CORP\jdoe`, "disconnected"},
		{"", "no_user"},
		{`CORP\other`, "no_user"},
	}
	for _, tc := range allowed {
		mCopy := machine
		mCopy.LoggedInUser = tc.user
		mCopy.SessionState = tc.state
		gid, src, approver, _, authErr := um.AuthorizeUnattendedStart(ctx, mCopy, time.Now().UTC().Add(15*time.Minute))
		if authErr != nil || gid != grant.ID || src != "maintenance_window" || approver != `CORP\jdoe` {
			t.Fatalf("expected allowed for (%q, %q), got gid=%q src=%q approver=%q err=%v", tc.user, tc.state, gid, src, approver, authErr)
		}
	}

	blocked := []struct {
		user  string
		state string
	}{
		{"jdoe", "disconnected"},
		{`CORP\other`, "active"},
		{`CORP\other`, "locked"},
		{`CORP\other`, "disconnected"},
	}
	for _, tc := range blocked {
		mCopy := machine
		mCopy.LoggedInUser = tc.user
		mCopy.SessionState = tc.state
		_, _, _, _, authErr := um.AuthorizeUnattendedStart(ctx, mCopy, time.Now().UTC().Add(15*time.Minute))
		if !errors.Is(authErr, ErrDifferentUserLoggedIn) {
			t.Fatalf("expected ErrDifferentUserLoggedIn for (%q, %q), got %v", tc.user, tc.state, authErr)
		}
	}

	logs, err := store.ListAuditLogs(ctx, 20, true, "UNATTENDED_SESSION_BLOCKED_USER_MISMATCH")
	if err != nil || len(logs) < len(blocked) {
		t.Fatalf("expected UNATTENDED_SESSION_BLOCKED_USER_MISMATCH audit entries >= %d, got %d err=%v", len(blocked), len(logs), err)
	}
}

func TestUnattendedUnlockVaultLifecycleAndPolicyGate(t *testing.T) {
	srv, store, hub := newTestServer(t)
	um := srv.unattended
	ctx := context.Background()

	m := seedTestMachine(t, store, hub, protocol.NewUUID())
	tech := &Identity{Subject: "tech1", Name: "Alice Tech", Role: RoleTechnician, Provider: "oidc"}
	admin := &Identity{Subject: "admin1", Name: "Bob Admin", Role: RoleAdmin, Provider: "oidc"}
	adminCookie := issueCookieForTest(t, srv, admin.Subject, admin.Role)

	// 1. Policy gate: default Global policy has AllowUnattendedUserUnlock = false -> password discarded.
	start := time.Now().UTC().Add(-1 * time.Minute)
	end := time.Now().UTC().Add(2 * time.Hour)
	gDisabled, err := um.RequestMaintenanceWindow(ctx, m.ID, "INC-ULK-1", "Patch", start, end, tech)
	if err != nil {
		t.Fatalf("RequestMaintenanceWindow(disabled): %v", err)
	}
	if err := um.HandleApprovalResult(ctx, m.ID, protocol.UnattendedApprovalResultEvent{
		GrantID:        gDisabled.ID,
		Granted:        true,
		ApprovedByUser: `CORP\jdoe`,
		ApprovedStart:  &start,
		ApprovedEnd:    &end,
		UnlockPassword: "UserSecret!1",
	}); err != nil {
		t.Fatalf("HandleApprovalResult(disabled): %v", err)
	}
	if um.HasUnlockCredential(gDisabled.ID) {
		t.Fatal("expected unlock credential NOT stored when policy allows_unattended_user_unlock=false")
	}
	gotDisabled, err := um.GetGrant(ctx, gDisabled.ID)
	if err != nil || gotDisabled.HasUnlockCredential {
		t.Fatalf("expected HasUnlockCredential=false, got %+v err=%v", gotDisabled, err)
	}
	_, _ = um.RevokeGrant(ctx, gDisabled.ID, "cleanup", admin)

	// 2. Enable AllowUnattendedUserUnlock on global policy.
	if _, err := store.UpsertPolicy(ctx, Policy{
		ID:                            "global",
		Name:                          "Global Default",
		ConsentTimeoutSeconds:         45,
		MaxSessionMinutes:             60,
		AllowUnattendedSystemFallback: true,
		AllowUnattendedUserUnlock:     true,
		AllowRemoteUACControl:         true,
		AllowTerminal:                 true,
		MaxTerminalMinutes:            15,
		FileTransferMode:              "both",
		MaxFileTransferMB:             50,
	}, admin.Subject); err != nil {
		t.Fatalf("UpsertPolicy: %v", err)
	}

	gEnabled, err := um.RequestMaintenanceWindow(ctx, m.ID, "INC-ULK-2", "Locked maintenance", start, end, tech)
	if err != nil {
		t.Fatalf("RequestMaintenanceWindow(enabled): %v", err)
	}
	if err := um.HandleApprovalResult(ctx, m.ID, protocol.UnattendedApprovalResultEvent{
		GrantID:        gEnabled.ID,
		Granted:        true,
		ApprovedByUser: `CORP\jdoe`,
		ApprovedStart:  &start,
		ApprovedEnd:    &end,
		UnlockPassword: "UserSecret!1",
	}); err != nil {
		t.Fatalf("HandleApprovalResult(enabled): %v", err)
	}
	if !um.HasUnlockCredential(gEnabled.ID) {
		t.Fatal("expected unlock credential stored in RAM when policy enabled")
	}
	gotEnabled, err := um.GetGrant(ctx, gEnabled.ID)
	if err != nil || !gotEnabled.HasUnlockCredential {
		t.Fatalf("expected GetGrant HasUnlockCredential=true, got %+v err=%v", gotEnabled, err)
	}
	if rawJSON, _ := json.Marshal(gotEnabled); strings.Contains(string(rawJSON), "UserSecret!1") {
		t.Fatalf("grant JSON must never expose unlock password: %s", string(rawJSON))
	}

	// Set machine session_state to locked for CORP\jdoe and attach yamux agent mock.
	if _, err := store.db.ExecContext(ctx, `UPDATE machines SET logged_in_user = ?, session_state = ? WHERE id = ?`, `CORP\jdoe`, "locked", m.ID); err != nil {
		t.Fatalf("update machine state: %v", err)
	}
	var (
		reqMu    sync.Mutex
		uacReqs  []protocol.UACInjectionRequest
	)
	attachMockAgentYamux(t, hub, m.ID, func(stream net.Conn) {
		defer func() { _ = stream.Close() }()
		var hdr [4]byte
		if _, err := io.ReadFull(stream, hdr[:]); err != nil || string(hdr[:]) != protocol.StreamMagicUAC {
			return
		}
		env, err := protocol.ReadFrame(stream)
		if err != nil {
			return
		}
		var req protocol.UACInjectionRequest
		if err := env.DecodePayload(&req); err != nil {
			return
		}
		reqMu.Lock()
		uacReqs = append(uacReqs, req)
		reqMu.Unlock()
		respPayload, _ := json.Marshal(protocol.UACInjectionResponse{OK: true})
		_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "UAC_RESP", Payload: respPayload})
	})

	sessID := protocol.NewUUID()
	now := time.Now().UTC()
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, unattended_grant_id, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, ?, ?, 'oidc', 'INC-ULK-2', 'Locked maintenance', 'unattended', ?, 'unattended_authorized', 'active', 1, 'tok', 'key', ?, ?)`,
		sessID, m.ID, admin.Subject, admin.Name, gEnabled.ID, now, now.Add(time.Hour),
	); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	// 3. Verify viewer-caps reports can_send_sas and can_unlock_user.
	capsReq := httptest.NewRequest(http.MethodGet, "/api/sessions/"+sessID+"/viewer-caps", nil)
	capsReq.AddCookie(adminCookie)
	capsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(capsRec, capsReq)
	if capsRec.Code != http.StatusOK {
		t.Fatalf("viewer-caps expected 200, got %d: %s", capsRec.Code, capsRec.Body.String())
	}
	var caps struct {
		CanSendSAS    bool   `json:"can_send_sas"`
		CanUnlockUser bool   `json:"can_unlock_user"`
		UnlockUser    string `json:"unlock_user"`
	}
	if err := json.Unmarshal(capsRec.Body.Bytes(), &caps); err != nil {
		t.Fatalf("decode viewer-caps: %v", err)
	}
	if !caps.CanSendSAS || !caps.CanUnlockUser || caps.UnlockUser != `CORP\jdoe` {
		t.Fatalf("unexpected viewer-caps: %+v", caps)
	}

	// 4. Send Ctrl+Alt+Del (SAS) over T2UA.
	sasReq := httptest.NewRequest(http.MethodPost, "/api/sessions/"+sessID+"/sas", nil)
	sasReq.AddCookie(adminCookie)
	sasRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sasRec, sasReq)
	if sasRec.Code != http.StatusOK {
		t.Fatalf("sas expected 200, got %d: %s", sasRec.Code, sasRec.Body.String())
	}

	// 5. Inject RAM unlock credential strictly with AllowLogonUI=true & LogonUIOnly=true.
	ulkReq := httptest.NewRequest(http.MethodPost, "/api/sessions/"+sessID+"/unlock-user", bytes.NewReader([]byte(`{}`)))
	ulkReq.AddCookie(adminCookie)
	ulkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ulkRec, ulkReq)
	if ulkRec.Code != http.StatusOK {
		t.Fatalf("unlock-user expected 200, got %d: %s", ulkRec.Code, ulkRec.Body.String())
	}

	reqMu.Lock()
	if len(uacReqs) != 2 || uacReqs[0].Op != protocol.UACOpSendSAS ||
		uacReqs[1].Op != protocol.UACOpType || !uacReqs[1].AllowLogonUI || !uacReqs[1].LogonUIOnly ||
		uacReqs[1].TypeMode != protocol.UACTypeModePasswordOnly ||
		uacReqs[1].Credentials == nil || uacReqs[1].Credentials.Password != "UserSecret!1" {
		reqMu.Unlock()
		t.Fatalf("unexpected T2UA requests dispatched: %+v", uacReqs)
	}
	reqMu.Unlock()

	if ulkLogs, err := store.ListAuditLogs(ctx, 20, true, "UNATTENDED_USER_UNLOCK_INJECTED"); err != nil || len(ulkLogs) == 0 {
		t.Fatalf("expected UNATTENDED_USER_UNLOCK_INJECTED audit log, got %d err=%v", len(ulkLogs), err)
	}

	// 6. Verify all vault wipe paths: RevokeGrant, RevokeGrantForStoppedSession, ClearAllUnlockCredentials, ReapExpired.
	if _, err := um.RevokeGrant(ctx, gEnabled.ID, "done", admin); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if um.HasUnlockCredential(gEnabled.ID) {
		t.Fatal("expected unlock credential wiped after RevokeGrant")
	}

	approveWithSecret := func(targetMachineID, ticket string, aStart, aEnd time.Time) string {
		t.Helper()
		g, err := um.RequestMaintenanceWindow(ctx, targetMachineID, ticket, "Cleanup test", start, end, tech)
		if err != nil {
			t.Fatalf("RequestMaintenanceWindow(%s): %v", ticket, err)
		}
		if err := um.HandleApprovalResult(ctx, targetMachineID, protocol.UnattendedApprovalResultEvent{
			GrantID:        g.ID,
			Granted:        true,
			ApprovedByUser: `CORP\jdoe`,
			ApprovedStart:  &aStart,
			ApprovedEnd:    &aEnd,
			UnlockPassword: "TempSecret!2",
		}); err != nil {
			t.Fatalf("HandleApprovalResult(%s): %v", ticket, err)
		}
		if !um.HasUnlockCredential(g.ID) {
			t.Fatalf("expected unlock credential stored for %s", g.ID)
		}
		return g.ID
	}

	mStop := seedTestMachine(t, store, hub, protocol.NewUUID())
	gStop := approveWithSecret(mStop.ID, "INC-WIPE-STOP", start, end)
	um.RevokeGrantForStoppedSession(ctx, gStop, admin.Subject, admin.Role, "technician_stopped")
	if um.HasUnlockCredential(gStop) {
		t.Fatal("expected unlock credential wiped after RevokeGrantForStoppedSession")
	}

	mKill := seedTestMachine(t, store, hub, protocol.NewUUID())
	gKill := approveWithSecret(mKill.ID, "INC-WIPE-KILL", start, end)
	um.ClearAllUnlockCredentials()
	if um.HasUnlockCredential(gKill) {
		t.Fatal("expected unlock credential wiped after ClearAllUnlockCredentials")
	}

	mExp := seedTestMachine(t, store, hub, protocol.NewUUID())
	gExp := approveWithSecret(mExp.ID, "INC-WIPE-EXP", start, end)
	if _, err := store.db.ExecContext(ctx, `UPDATE unattended_grants SET approved_end = ? WHERE id = ?`, time.Now().UTC().Add(-1*time.Minute), gExp); err != nil {
		t.Fatalf("backdate grant approved_end: %v", err)
	}
	um.ReapExpired(ctx)
	if um.HasUnlockCredential(gExp) {
		t.Fatal("expected unlock credential wiped after ReapExpired")
	}
}
