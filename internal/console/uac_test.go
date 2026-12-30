package console

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

func TestUACInjectionPolicyManualAndOpenBaoLeaseHold(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "UAC-PC")
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	// Enable elevated operations and remote UAC control in policy.
	_ = doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		ID:                    "global",
		ConsentTimeoutSeconds: 45,
		MaxSessionMinutes:     60,
		AllowRemoteUACControl: true,
		AllowTerminal:         true,
		AllowElevatedTerminal: true,
		MaxTerminalMinutes:    15,
		FileTransferMode:      "both",
		MaxFileTransferMB:     50,
	})

	// Seed active viewer-connected support session owned by adm1 (required for remote UAC injection).
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'adm1', 'Admin One', 'oidc', 'INC-400', 'attended', 'granted', 'active', 1, 'tok', 'hmac', ?, ?)`,
		protocol.NewUUID(), m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed active session: %v", err)
	}

	// 1. Default system PAM mode rejects UAC injection with ERR_UAC_REQUIRES_PAM.
	sysRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/uac/inject", adminCookie, map[string]any{
		"ticket_ref": "INC-400",
	})
	if sysRec.Code != http.StatusBadRequest || !strings.Contains(sysRec.Body.String(), protocol.ErrCodeUACRequiresPAM) {
		t.Fatalf("expected 400 ERR_UAC_REQUIRES_PAM in system mode, got %d: %s", sysRec.Code, sysRec.Body.String())
	}

	// 2. Switch to Manual PAM; technician is rejected.
	manPM, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderManual,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		Manual:           config.PAMManualConfig{LockUsername: true, CacheTTLMinutes: 0},
	})
	if err != nil {
		t.Fatalf("NewPAMManager(manual): %v", err)
	}
	srv.SetPAMManager(manPM)
	t.Cleanup(manPM.Close)

	techRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/uac/inject", techCookie, map[string]any{
		"ticket_ref": "INC-401",
	})
	if techRec.Code != http.StatusForbidden || !strings.Contains(techRec.Body.String(), "ERR_ELEVATION_REQUIRES_ADMIN") {
		t.Fatalf("expected 403 ERR_ELEVATION_REQUIRES_ADMIN, got %d: %s", techRec.Code, techRec.Body.String())
	}

	// Missing manual password returns 403 ERR_PAM_CREDENTIALS_REQUIRED.
	noPassRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/uac/inject", adminCookie, map[string]any{
		"ticket_ref": "INC-401",
	})
	if noPassRec.Code != http.StatusForbidden || !strings.Contains(noPassRec.Body.String(), protocol.ErrCodePAMCredentialsRequired) {
		t.Fatalf("expected 403 ERR_PAM_CREDENTIALS_REQUIRED, got %d: %s", noPassRec.Code, noPassRec.Body.String())
	}

	// 3. Attach mock agent handling T2UA streams.
	var (
		mu         sync.Mutex
		staged     bool
		stagedCred *protocol.PAMCredentials
		expiresAt  time.Time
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
		sendResp := func(r protocol.UACInjectionResponse) {
			p, _ := json.Marshal(r)
			_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "UAC_RESP", Timestamp: time.Now().UTC(), Payload: p})
		}

		mu.Lock()
		defer mu.Unlock()
		switch req.Op {
		case protocol.UACOpStage:
			staged = true
			stagedCred = req.Credentials
			expiresAt = time.Now().UTC().Add(time.Duration(req.TTLSeconds) * time.Second)
			sendResp(protocol.UACInjectionResponse{
				OK: true,
				Status: &protocol.UACInjectionStatus{
					ProviderInstalled:   true,
					Staged:              true,
					Account:             `CORP\t2-adm1`,
					Actor:               req.Actor,
					TicketRef:           req.TicketRef,
					ExpiresAt:           expiresAt,
					TTLRemainingSeconds: req.TTLSeconds,
				},
			})
		case protocol.UACOpStatus:
			st := protocol.UACInjectionStatus{ProviderInstalled: true, Staged: staged}
			if staged {
				st.Account = `CORP\t2-adm1`
				st.ExpiresAt = expiresAt
				st.TTLRemainingSeconds = 20
			}
			sendResp(protocol.UACInjectionResponse{OK: true, Status: &st})
		case protocol.UACOpCancel:
			staged = false
			stagedCred = nil
			sendResp(protocol.UACInjectionResponse{
				OK:     true,
				Status: &protocol.UACInjectionStatus{ProviderInstalled: true, Staged: false},
			})
		}
	})

	const secretUAC = "UACManualSecret!88"
	injRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/uac/inject", adminCookie, map[string]any{
		"ttl_seconds":  25,
		"ticket_ref":   "INC-402",
		"reason":       "approve printer driver UAC",
		"pam_password": secretUAC,
	})
	if injRec.Code != http.StatusCreated {
		t.Fatalf("POST /uac/inject expected 201, got %d: %s", injRec.Code, injRec.Body.String())
	}
	mu.Lock()
	gotCred := stagedCred
	mu.Unlock()
	if gotCred == nil || gotCred.Domain != "CORP" || gotCred.Username != "t2-adm1" || gotCred.Password != secretUAC {
		t.Fatalf("unexpected staged UAC cred on agent: %+v", gotCred)
	}

	// Audit log must record UAC_CREDENTIAL_STAGED and NEVER contain password.
	logs, _ := store.ListAuditLogs(t.Context(), 20, false, "")
	for _, l := range logs {
		if strings.Contains(l.MetadataJSON, secretUAC) {
			t.Fatalf("UAC secret leaked into audit log %s: %s", l.Action, l.MetadataJSON)
		}
	}

	stRec := doJSONReq(t, handler, http.MethodGet, "/api/machines/"+m.ID+"/uac/status", adminCookie, nil)
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"staged":true`) {
		t.Fatalf("GET /uac/status unexpected: %d %s", stRec.Code, stRec.Body.String())
	}

	cancelRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/uac/cancel", adminCookie, nil)
	if cancelRec.Code != http.StatusOK || !strings.Contains(cancelRec.Body.String(), `"staged":false`) {
		t.Fatalf("POST /uac/cancel unexpected: %d %s", cancelRec.Code, cancelRec.Body.String())
	}

	// 4. OpenBao mode holds lease during staged window and rotates only on cancel/expiry.
	var rotations atomic.Int32
	rotatedCh := make(chan struct{}, 2)
	mockBao := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ldap/static-cred/t2-adm1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"username": "t2-adm1", "password": "BaoUACSecret!1"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ldap/rotate-role/t2-adm1":
			rotations.Add(1)
			rotatedCh <- struct{}{}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	baoPM, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderOpenBao,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		OpenBao: config.PAMOpenBaoConfig{
			URL:                   "https://openbao.test.local:8200",
			MountPath:             "ldap",
			AuthMethod:            "token",
			Token:                 "tok",
			RotateOnSessionEnd:    true,
			RotateCooldownSeconds: 0,
			TimeoutSeconds:        5,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager(openbao): %v", err)
	}
	baoPM.SetHTTPClient(&http.Client{Transport: handlerRoundTripper{handler: mockBao}})
	srv.SetPAMManager(baoPM)
	t.Cleanup(baoPM.Close)

	baoInj := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/uac/inject", adminCookie, map[string]any{
		"ttl_seconds": 30,
		"ticket_ref":  "INC-403",
	})
	if baoInj.Code != http.StatusCreated {
		t.Fatalf("OpenBao POST /uac/inject expected 201, got %d: %s", baoInj.Code, baoInj.Body.String())
	}
	// Must NOT rotate while staged!
	time.Sleep(60 * time.Millisecond)
	if rotations.Load() != 0 {
		t.Fatalf("expected 0 OpenBao rotations while UAC credential is staged, got %d", rotations.Load())
	}

	// Cancel releases the held lease and triggers rotation.
	_ = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/uac/cancel", adminCookie, nil)
	select {
	case <-rotatedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected OpenBao rotation after canceling staged UAC credential")
	}
}

func TestSessionUACTypeRBACPolicyOpenBaoLeaseHoldAndAudit(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "UAC-TYPE-PC")
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	_ = doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		ID:                    "global",
		ConsentTimeoutSeconds: 45,
		MaxSessionMinutes:     60,
		AllowRemoteUACControl: true,
		AllowTerminal:         true,
		AllowElevatedTerminal: true,
		MaxTerminalMinutes:    15,
		FileTransferMode:      "both",
		MaxFileTransferMB:     50,
	})

	sessID := protocol.NewUUID()
	_, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'adm1', 'Admin One', 'oidc', 'INC-555', 'attended', 'granted', 'active', 1, 'tok', 'hmac', ?, ?)`,
		sessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	)
	if err != nil {
		t.Fatalf("insert session: %v", err)
	}

	// 1. Default system PAM mode rejects typing with 400 ERR_UAC_REQUIRES_PAM.
	sysRec := doJSONReq(t, handler, http.MethodPost, "/api/sessions/"+sessID+"/uac/type", adminCookie, map[string]any{
		"mode": protocol.UACTypeModePasswordOnly,
	})
	if sysRec.Code != http.StatusBadRequest || !strings.Contains(sysRec.Body.String(), protocol.ErrCodeUACRequiresPAM) {
		t.Fatalf("expected 400 ERR_UAC_REQUIRES_PAM, got %d: %s", sysRec.Code, sysRec.Body.String())
	}

	// 2. Technician rejected even when manual PAM is configured.
	manPM, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderManual,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		Manual:           config.PAMManualConfig{LockUsername: true, CacheTTLMinutes: 0},
	})
	if err != nil {
		t.Fatalf("NewPAMManager(manual): %v", err)
	}
	srv.SetPAMManager(manPM)
	t.Cleanup(manPM.Close)

	techRec := doJSONReq(t, handler, http.MethodPost, "/api/sessions/"+sessID+"/uac/type", techCookie, map[string]any{})
	if techRec.Code != http.StatusForbidden || !strings.Contains(techRec.Body.String(), "ERR_ELEVATION_REQUIRES_ADMIN") {
		t.Fatalf("expected 403 ERR_ELEVATION_REQUIRES_ADMIN, got %d: %s", techRec.Code, techRec.Body.String())
	}

	// Missing manual password returns 403 ERR_PAM_CREDENTIALS_REQUIRED.
	noPassRec := doJSONReq(t, handler, http.MethodPost, "/api/sessions/"+sessID+"/uac/type", adminCookie, map[string]any{})
	if noPassRec.Code != http.StatusForbidden || !strings.Contains(noPassRec.Body.String(), protocol.ErrCodePAMCredentialsRequired) {
		t.Fatalf("expected 403 ERR_PAM_CREDENTIALS_REQUIRED, got %d: %s", noPassRec.Code, noPassRec.Body.String())
	}

	// 3. Inactive session returns 409 ERR_SESSION_INACTIVE.
	inactiveSessID := protocol.NewUUID()
	_, _ = store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'adm1', 'Admin One', 'oidc', 'INC-556', 'attended', 'granted', 'stopped', 'tok', 'hmac', ?, ?)`,
		inactiveSessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	)
	inactiveRec := doJSONReq(t, handler, http.MethodPost, "/api/sessions/"+inactiveSessID+"/uac/type", adminCookie, map[string]any{})
	if inactiveRec.Code != http.StatusConflict || !strings.Contains(inactiveRec.Body.String(), "ERR_SESSION_INACTIVE") {
		t.Fatalf("expected 409 ERR_SESSION_INACTIVE, got %d: %s", inactiveRec.Code, inactiveRec.Body.String())
	}

	// 4. Mock agent handles UACOpType over T2UA.
	var (
		mu          sync.Mutex
		lastReq     protocol.UACInjectionRequest
		uacNotFocus atomic.Bool
	)
	attachMockAgentYamux(t, hub, m.ID, func(stream net.Conn) {
		defer func() { _ = stream.Close() } ()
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
		sendResp := func(r protocol.UACInjectionResponse) {
			p, _ := json.Marshal(r)
			_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "UAC_RESP", Timestamp: time.Now().UTC(), Payload: p})
		}
		if req.Op != protocol.UACOpType {
			sendResp(protocol.UACInjectionResponse{OK: false, Code: "ERR_UNSUPPORTED_OP"})
			return
		}
		mu.Lock()
		lastReq = req
		mu.Unlock()
		if uacNotFocus.Load() {
			sendResp(protocol.UACInjectionResponse{OK: false, Code: protocol.ErrCodeUACNotActive, Error: "No active UAC prompt focused"})
			return
		}
		sendResp(protocol.UACInjectionResponse{OK: true})
	})

	const typedSecret = "ManualTypeSecret!42"
	okRec := doJSONReq(t, handler, http.MethodPost, "/api/sessions/"+sessID+"/uac/type", adminCookie, map[string]any{
		"mode":         protocol.UACTypeModeUserAndPassword,
		"pam_password": typedSecret,
	})
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", okRec.Code, okRec.Body.String())
	}
	mu.Lock()
	gotReq := lastReq
	mu.Unlock()
	if gotReq.Op != protocol.UACOpType || gotReq.TypeMode != protocol.UACTypeModeUserAndPassword ||
		gotReq.Credentials == nil || gotReq.Credentials.Username != "t2-adm1" || gotReq.Credentials.Password != typedSecret {
		t.Fatalf("unexpected T2UA UACOpType payload: %+v", gotReq)
	}

	// ERR_UAC_NOT_ACTIVE returns 409 Conflict.
	uacNotFocus.Store(true)
	conflictRec := doJSONReq(t, handler, http.MethodPost, "/api/sessions/"+sessID+"/uac/type", adminCookie, map[string]any{
		"mode":         protocol.UACTypeModePasswordOnly,
		"pam_password": typedSecret,
	})
	if conflictRec.Code != http.StatusConflict || !strings.Contains(conflictRec.Body.String(), protocol.ErrCodeUACNotActive) {
		t.Fatalf("expected 409 ERR_UAC_NOT_ACTIVE, got %d: %s", conflictRec.Code, conflictRec.Body.String())
	}
	uacNotFocus.Store(false)

	// Verify audit trail recorded UAC_CREDENTIAL_TYPED and NEVER contains the password.
	logs, _ := store.ListAuditLogs(t.Context(), 30, false, "")
	foundTyped := false
	for _, l := range logs {
		if strings.Contains(l.MetadataJSON, typedSecret) {
			t.Fatalf("password leaked into audit log %s: %s", l.Action, l.MetadataJSON)
		}
		if l.Action == "UAC_CREDENTIAL_TYPED" {
			foundTyped = true
		}
	}
	if !foundTyped {
		t.Fatal("expected UAC_CREDENTIAL_TYPED audit entry")
	}

	// 5. OpenBao mode holds lease across the 30s approval window (no immediate rotation).
	var rotations atomic.Int32
	mockBao := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ldap/static-cred/t2-adm1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"username": "t2-adm1", "password": "BaoTypeSecret!9"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ldap/rotate-role/t2-adm1":
			rotations.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	baoPM, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderOpenBao,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		OpenBao: config.PAMOpenBaoConfig{
			URL:                   "https://openbao.test.local:8200",
			MountPath:             "ldap",
			AuthMethod:            "token",
			Token:                 "tok",
			RotateOnSessionEnd:    true,
			RotateCooldownSeconds: 0,
			TimeoutSeconds:        5,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager(openbao): %v", err)
	}
	baoPM.SetHTTPClient(&http.Client{Transport: handlerRoundTripper{handler: mockBao}})
	srv.SetPAMManager(baoPM)
	t.Cleanup(baoPM.Close)

	baoType := doJSONReq(t, handler, http.MethodPost, "/api/sessions/"+sessID+"/uac/type", adminCookie, map[string]any{
		"mode": protocol.UACTypeModePasswordOnly,
	})
	if baoType.Code != http.StatusOK {
		t.Fatalf("OpenBao POST /uac/type expected 200, got %d: %s", baoType.Code, baoType.Body.String())
	}
	time.Sleep(60 * time.Millisecond)
	if rotations.Load() != 0 {
		t.Fatalf("expected 0 OpenBao rotations immediately after UAC typing (lease held for Yes click), got %d", rotations.Load())
	}
}
