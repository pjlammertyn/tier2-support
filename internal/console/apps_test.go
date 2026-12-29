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

func TestSplitCommandArgsAndCustomExecutableValidation(t *testing.T) {
	args, err := splitCommandArgs(`/quiet /log "C:\Temp\my install.log" 'single arg'`)
	if err != nil {
		t.Fatalf("splitCommandArgs failed: %v", err)
	}
	want := []string{"/quiet", "/log", `C:\Temp\my install.log`, "single arg"}
	if len(args) != len(want) {
		t.Fatalf("got %#v, want %#v", args, want)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Fatalf("arg[%d] = %q, want %q", i, args[i], want[i])
		}
	}

	if _, err := splitCommandArgs(`"unclosed`); err == nil {
		t.Fatal("expected error for unclosed quote")
	}

	if _, err := validateCustomExecutablePath(`\\server\share\evil.exe`); err == nil {
		t.Fatal("expected UNC path rejected")
	}
	if _, err := validateCustomExecutablePath(`C:\Windows\..\evil.exe`); err == nil {
		t.Fatal("expected traversal path rejected")
	}
	if _, err := validateCustomExecutablePath(`mmc.exe`); err == nil {
		t.Fatal("expected relative path rejected")
	}
	got, err := validateCustomExecutablePath(`C:/Windows/System32/mmc.exe`)
	if err != nil || got != `C:\Windows\System32\mmc.exe` {
		t.Fatalf("unexpected validated path: got=%q err=%v", got, err)
	}
}

func TestElevatedAppsPresetsPolicyRBACManualAndOpenBao(t *testing.T) {
	srv, store, hub := newTestServer(t)
	pm, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderManual,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		Manual: config.PAMManualConfig{
			LockUsername:    true,
			CacheTTLMinutes: 0,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager: %v", err)
	}
	srv.SetPAMManager(pm)
	t.Cleanup(pm.Close)

	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "APPS-PC")
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	// 1. Presets endpoint returns built-in catalog.
	presRec := doJSONReq(t, handler, http.MethodGet, "/api/elevated-apps/presets", techCookie, nil)
	if presRec.Code != http.StatusOK {
		t.Fatalf("GET /api/elevated-apps/presets: %d %s", presRec.Code, presRec.Body.String())
	}
	var presets []ElevatedAppPreset
	_ = json.Unmarshal(presRec.Body.Bytes(), &presets)
	if len(presets) < 5 {
		t.Fatalf("expected built-in presets, got %d", len(presets))
	}

	// 2. Technician cannot launch elevated GUI apps.
	techRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", techCookie, map[string]any{
		"preset":     "devmgmt",
		"ticket_ref": "INC-300",
	})
	if techRec.Code != http.StatusForbidden || !strings.Contains(techRec.Body.String(), "ERR_ELEVATION_REQUIRES_ADMIN") {
		t.Fatalf("expected 403 ERR_ELEVATION_REQUIRES_ADMIN, got %d: %s", techRec.Code, techRec.Body.String())
	}

	// 3. Disabled policy blocks elevated app launch.
	_ = doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		ID:                    "global",
		ConsentTimeoutSeconds: 45,
		MaxSessionMinutes:     60,
		AllowTerminal:         true,
		AllowElevatedTerminal: false,
		MaxTerminalMinutes:    15,
		FileTransferMode:      "both",
		MaxFileTransferMB:     50,
	})
	disRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"preset":     "devmgmt",
		"ticket_ref": "INC-300",
	})
	if disRec.Code != http.StatusForbidden || !strings.Contains(disRec.Body.String(), "ERR_ELEVATED_APP_DISABLED") {
		t.Fatalf("expected 403 ERR_ELEVATED_APP_DISABLED, got %d: %s", disRec.Code, disRec.Body.String())
	}

	// Enable policy.
	_ = doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		ID:                    "global",
		ConsentTimeoutSeconds: 45,
		MaxSessionMinutes:     60,
		AllowTerminal:         true,
		AllowElevatedTerminal: true,
		MaxTerminalMinutes:    15,
		FileTransferMode:      "both",
		MaxFileTransferMB:     50,
	})

	// 3b. Launch rejected with 409 ERR_ACTIVE_SESSION_REQUIRED when no active support session exists (or only pending/stopped).
	noSessRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"preset":     "devmgmt",
		"ticket_ref": "INC-299",
	})
	if noSessRec.Code != http.StatusConflict || !strings.Contains(noSessRec.Body.String(), protocol.ErrCodeActiveSupportSessionRequired) {
		t.Fatalf("expected 409 ERR_ACTIVE_SESSION_REQUIRED without session, got %d: %s", noSessRec.Code, noSessRec.Body.String())
	}
	awaitingSessID := protocol.NewUUID()
	_, _ = store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'adm1', 'Admin', 'oidc', 'INC-299', 'attended', 'pending', 'awaiting_consent', 'tok', 'hmac', ?, ?)`,
		awaitingSessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	)
	pendingSessRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"preset":     "devmgmt",
		"ticket_ref": "INC-299",
	})
	if pendingSessRec.Code != http.StatusConflict || !strings.Contains(pendingSessRec.Body.String(), protocol.ErrCodeActiveSupportSessionRequired) {
		t.Fatalf("expected 409 ERR_ACTIVE_SESSION_REQUIRED for awaiting_consent session, got %d: %s", pendingSessRec.Code, pendingSessRec.Body.String())
	}

	// Seed active support session for m.ID without connected viewer yet — launch must be rejected.
	activeSessID := protocol.NewUUID()
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'adm1', 'Admin', 'oidc', 'INC-300', 'attended', 'granted', 'active', 0, 'tok', 'hmac', ?, ?)`,
		activeSessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed active session: %v", err)
	}
	unconnRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"preset":     "devmgmt",
		"ticket_ref": "INC-299",
	})
	if unconnRec.Code != http.StatusConflict || !strings.Contains(unconnRec.Body.String(), protocol.ErrCodeActiveSupportSessionRequired) {
		t.Fatalf("expected 409 ERR_ACTIVE_SESSION_REQUIRED when viewer_connected=0, got %d: %s", unconnRec.Code, unconnRec.Body.String())
	}

	// Transition session to viewer_connected = 1 (viewer opened).
	if _, err := store.db.ExecContext(t.Context(), `UPDATE sessions SET viewer_connected = 1 WHERE id = ?`, activeSessID); err != nil {
		t.Fatalf("set viewer_connected: %v", err)
	}

	// 4. UNC executable rejected.
	uncRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"executable": `\\evil\share\payload.exe`,
		"ticket_ref": "INC-300",
	})
	if uncRec.Code != http.StatusBadRequest || !strings.Contains(uncRec.Body.String(), protocol.ErrCodeInvalidExecutable) {
		t.Fatalf("expected 400 ERR_INVALID_EXECUTABLE, got %d: %s", uncRec.Code, uncRec.Body.String())
	}

	// 5. Missing manual password rejected.
	noPassRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"preset":     "services",
		"ticket_ref": "INC-301",
	})
	if noPassRec.Code != http.StatusForbidden || !strings.Contains(noPassRec.Body.String(), protocol.ErrCodePAMCredentialsRequired) {
		t.Fatalf("expected 403 ERR_PAM_CREDENTIALS_REQUIRED, got %d: %s", noPassRec.Code, noPassRec.Body.String())
	}

	// 6. Attach mock agent handling T2EA streams (launch, list, stop).
	var (
		mu       sync.Mutex
		apps     = map[string]protocol.ElevatedAppInfo{}
		lastReq  protocol.ElevatedAppRequest
	)
	attachMockAgentYamux(t, hub, m.ID, func(stream net.Conn) {
		defer func() { _ = stream.Close() }()
		var hdr [4]byte
		if _, err := io.ReadFull(stream, hdr[:]); err != nil || string(hdr[:]) != protocol.StreamMagicElevatedApp {
			return
		}
		env, err := protocol.ReadFrame(stream)
		if err != nil {
			return
		}
		var req protocol.ElevatedAppRequest
		if err := env.DecodePayload(&req); err != nil {
			return
		}
		sendResp := func(r protocol.ElevatedAppResponse) {
			p, _ := json.Marshal(r)
			_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "APP_RESP", Timestamp: time.Now().UTC(), Payload: p})
		}

		switch req.Op {
		case protocol.ElevatedAppOpLaunch:
			mu.Lock()
			lastReq = req
			info := protocol.ElevatedAppInfo{
				AppID:      req.AppID,
				Preset:     req.Preset,
				Executable: req.Executable,
				Args:       req.Args,
				Username:   `CORP\t2-adm1`,
				Actor:      req.Actor,
				TicketRef:  req.TicketRef,
				PID:        7777,
				StartedAt:  time.Now().UTC(),
				ExpiresAt:  req.ExpiresAt,
			}
			apps[info.AppID] = info
			mu.Unlock()
			sendResp(protocol.ElevatedAppResponse{OK: true, App: &info})
		case protocol.ElevatedAppOpList:
			mu.Lock()
			out := make([]protocol.ElevatedAppInfo, 0, len(apps))
			for _, a := range apps {
				out = append(out, a)
			}
			mu.Unlock()
			sendResp(protocol.ElevatedAppResponse{OK: true, Apps: out})
		case protocol.ElevatedAppOpStop:
			mu.Lock()
			stopped := 0
			if req.AppID != "" {
				if _, ok := apps[req.AppID]; ok {
					delete(apps, req.AppID)
					stopped = 1
				}
			} else {
				stopped = len(apps)
				apps = map[string]protocol.ElevatedAppInfo{}
			}
			mu.Unlock()
			sendResp(protocol.ElevatedAppResponse{OK: true, Stopped: stopped})
		}
	})

	const manualPass = "AppLaunchPass!42"
	launchRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"preset":       "services",
		"ticket_ref":   "INC-302",
		"reason":       "restart spooler",
		"pam_password": manualPass,
	})
	if launchRec.Code != http.StatusCreated {
		t.Fatalf("POST /apps/launch expected 201, got %d: %s", launchRec.Code, launchRec.Body.String())
	}
	mu.Lock()
	gotReq := lastReq
	mu.Unlock()
	if gotReq.Executable != `C:\Windows\System32\mmc.exe` || len(gotReq.Args) != 1 || gotReq.Args[0] != "services.msc" {
		t.Fatalf("unexpected preset launch request: %+v", gotReq)
	}
	if gotReq.Credentials == nil || gotReq.Credentials.Username != "t2-adm1" || gotReq.Credentials.Password != manualPass {
		t.Fatalf("unexpected PAM creds delivered to agent: %+v", gotReq.Credentials)
	}

	// Custom exe + args_line redaction in audit log.
	customRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"executable":   `C:\Installers\setup.exe`,
		"args_line":    `/quiet -Password "InstallerSecret99"`,
		"ticket_ref":   "INC-303",
		"pam_password": manualPass,
	})
	if customRec.Code != http.StatusCreated {
		t.Fatalf("custom POST /apps/launch expected 201, got %d: %s", customRec.Code, customRec.Body.String())
	}
	logs, _ := store.ListAuditLogs(t.Context(), 20, false, "")
	for _, l := range logs {
		if strings.Contains(l.MetadataJSON, manualPass) || strings.Contains(l.MetadataJSON, "InstallerSecret99") {
			t.Fatalf("secret leaked in audit log %s: %s", l.Action, l.MetadataJSON)
		}
	}

	// List running elevated apps.
	listRec := doJSONReq(t, handler, http.MethodGet, "/api/machines/"+m.ID+"/apps", adminCookie, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /apps expected 200, got %d: %s", listRec.Code, listRec.Body.String())
	}
	var listOut struct {
		OK   bool                       `json:"ok"`
		Apps []protocol.ElevatedAppInfo `json:"apps"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listOut)
	if len(listOut.Apps) != 2 {
		t.Fatalf("expected 2 running elevated apps, got %d", len(listOut.Apps))
	}

	// Stop all elevated apps.
	stopRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/stop", adminCookie, map[string]string{
		"reason": "done",
	})
	if stopRec.Code != http.StatusOK {
		t.Fatalf("POST /apps/stop expected 200, got %d: %s", stopRec.Code, stopRec.Body.String())
	}
	var stopOut struct {
		Stopped int `json:"stopped"`
	}
	_ = json.Unmarshal(stopRec.Body.Bytes(), &stopOut)
	if stopOut.Stopped != 2 {
		t.Fatalf("expected 2 stopped apps, got %d", stopOut.Stopped)
	}

	// 7. OpenBao retry test for /apps/launch.
	var baoReads atomic.Int32
	mockBao := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ldap/static-cred/t2-adm1":
			n := baoReads.Add(1)
			pw := "BaoAppPass-1"
			if n >= 2 {
				pw = "BaoAppPass-2"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"username": "t2-adm1", "password": pw},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ldap/rotate-role/t2-adm1":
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

	var baoAttempts atomic.Int32
	attachMockAgentYamux(t, hub, m.ID, func(stream net.Conn) {
		defer func() { _ = stream.Close() }()
		var hdr [4]byte
		if _, err := io.ReadFull(stream, hdr[:]); err != nil {
			return
		}
		env, _ := protocol.ReadFrame(stream)
		var req protocol.ElevatedAppRequest
		_ = env.DecodePayload(&req)
		var resp protocol.ElevatedAppResponse
		if req.Op == protocol.ElevatedAppOpStop {
			resp = protocol.ElevatedAppResponse{OK: true, Stopped: 1}
		} else {
			att := baoAttempts.Add(1)
			if att == 1 && req.Credentials != nil && req.Credentials.Password == "BaoAppPass-1" {
				resp = protocol.ElevatedAppResponse{OK: false, Code: protocol.ErrCodePAMInvalidCredentials, Error: "AD lag"}
			} else if req.Credentials != nil && req.Credentials.Password == "BaoAppPass-2" {
				resp = protocol.ElevatedAppResponse{OK: true, App: &protocol.ElevatedAppInfo{AppID: req.AppID, Executable: req.Executable, PID: 8888, Username: `CORP\t2-adm1`}}
			} else {
				resp = protocol.ElevatedAppResponse{OK: false, Code: "ERR_UNEXPECTED", Error: "unexpected creds"}
			}
		}
		p, _ := json.Marshal(resp)
		_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "APP_RESP", Timestamp: time.Now().UTC(), Payload: p})
	})

	baoLaunch := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"preset":     "taskmgr",
		"ticket_ref": "INC-304",
	})
	if baoLaunch.Code != http.StatusCreated || baoAttempts.Load() != 2 {
		t.Fatalf("expected OpenBao elevated app launch retry to succeed, code=%d attempts=%d body=%s", baoLaunch.Code, baoAttempts.Load(), baoLaunch.Body.String())
	}

	// 8. Stop active session with close_elevated_apps=true closes running elevated apps and reports count.
	stopSessRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/sessions/stop", adminCookie, map[string]any{
		"session_id":          activeSessID,
		"close_elevated_apps": true,
	})
	if stopSessRec.Code != http.StatusOK {
		t.Fatalf("POST /sessions/stop expected 200, got %d: %s", stopSessRec.Code, stopSessRec.Body.String())
	}
	var stopSessOut struct {
		Stopped            int `json:"stopped"`
		ClosedElevatedApps int `json:"closed_elevated_apps"`
	}
	_ = json.Unmarshal(stopSessRec.Body.Bytes(), &stopSessOut)
	if stopSessOut.Stopped != 1 || stopSessOut.ClosedElevatedApps != 1 {
		t.Fatalf("expected stopped=1 and closed_elevated_apps=1, got %+v", stopSessOut)
	}
}
