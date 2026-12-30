package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestPAMManualModeEndToEndTerminalFilesAndCacheLifecycle(t *testing.T) {
	srv, store, hub := newTestServer(t)
	pm, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderManual,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		Manual: config.PAMManualConfig{
			LockUsername:    true,
			CacheTTLMinutes: 15,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager: %v", err)
	}
	srv.SetPAMManager(pm)
	t.Cleanup(pm.Close)

	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "PAM-MANUAL-PC")
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'adm1', 'Admin 1', 'oidc', 'INC-2001', 'PAM manual test session', 'attended', 'granted', 'active', 1, 'tok-pam1', 'hmac', ?, ?)`,
		protocol.NewUUID(), m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed active session for adm1: %v", err)
	}

	// Enable elevated terminal + file transfer policy.
	polRec := doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		ID:                    "global",
		ConsentTimeoutSeconds: 45,
		MaxSessionMinutes:     60,
		AllowTerminal:         true,
		AllowElevatedTerminal: true,
		MaxTerminalMinutes:    15,
		FileTransferMode:      "both",
		MaxFileTransferMB:     50,
	})
	if polRec.Code != http.StatusOK {
		t.Fatalf("PUT policy: %d %s", polRec.Code, polRec.Body.String())
	}

	// 1. PAM status reports manual, locked account CORP\t2-adm1, not cached yet.
	stRec := doJSONReq(t, handler, http.MethodGet, "/api/pam/status", adminCookie, nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /api/pam/status: %d %s", stRec.Code, stRec.Body.String())
	}
	var st PAMStatusResponse
	_ = json.Unmarshal(stRec.Body.Bytes(), &st)
	if st.Provider != config.PAMProviderManual || st.Account != `CORP\t2-adm1` || st.Cached {
		t.Fatalf("unexpected initial PAM status: %+v", st)
	}

	// 2. Elevated terminal without password returns 403 ERR_PAM_CREDENTIALS_REQUIRED.
	noPassRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", adminCookie, map[string]string{
		"privilege":  "elevated",
		"shell":      "powershell",
		"ticket_ref": "INC-2001",
	})
	if noPassRec.Code != http.StatusForbidden || !strings.Contains(noPassRec.Body.String(), protocol.ErrCodePAMCredentialsRequired) {
		t.Fatalf("expected 403 ERR_PAM_CREDENTIALS_REQUIRED, got %d: %s", noPassRec.Code, noPassRec.Body.String())
	}

	// 3. Attach mock agent capturing PAM credentials on both terminal and file streams.
	remoteDir := t.TempDir()
	const remoteWinDir = `C:\Temp\tier2-pam-test`
	var (
		mu             sync.Mutex
		lastTermCred   *protocol.PAMCredentials
		lastFileCred   *protocol.PAMCredentials
		rejectNextFile atomic.Bool
	)
	attachMockAgentYamux(t, hub, m.ID, func(stream net.Conn) {
		defer func() { _ = stream.Close() }()
		var hdr [4]byte
		if _, err := io.ReadFull(stream, hdr[:]); err != nil {
			return
		}
		switch string(hdr[:]) {
		case protocol.StreamMagicTerminal:
			openEnv, err := protocol.ReadFrame(stream)
			if err != nil || openEnv.Type != protocol.MsgTermOpen {
				return
			}
			var req protocol.TerminalOpenRequest
			_ = openEnv.DecodePayload(&req)
			mu.Lock()
			lastTermCred = req.Credentials
			mu.Unlock()
			readyEnv, _ := protocol.NewEnvelope(protocol.MsgTermReady, "", protocol.TerminalReadyEvent{
				TerminalID: req.TerminalID,
				Privilege:  req.Privilege,
				Shell:      req.Shell,
				Username:   `CORP\t2-adm1 (elevated)`,
				PID:        9001,
				ConPTY:     true,
			})
			_ = protocol.WriteFrame(stream, readyEnv)
			for {
				env, rErr := protocol.ReadFrame(stream)
				if rErr != nil {
					return
				}
				if env.Type == protocol.MsgTermClose {
					closeEnv, _ := protocol.NewEnvelope(protocol.MsgTermClose, "", protocol.TerminalCloseFrame{Reason: "done"})
					_ = protocol.WriteFrame(stream, closeEnv)
					return
				}
			}
		case protocol.StreamMagicFileTransfer:
			env, err := protocol.ReadFrame(stream)
			if err != nil {
				return
			}
			var req protocol.FileTransferRequest
			if err := env.DecodePayload(&req); err != nil {
				return
			}
			mu.Lock()
			lastFileCred = req.Credentials
			mu.Unlock()
			sendResp := func(r protocol.FileTransferResponse) {
				p, _ := json.Marshal(r)
				_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "FILE_RESP", Timestamp: time.Now().UTC(), Payload: p})
			}
			if rejectNextFile.Swap(false) {
				sendResp(protocol.FileTransferResponse{
					OK:    false,
					Code:  protocol.ErrCodePAMInvalidCredentials,
					Error: "bad password",
				})
				return
			}
			switch req.Op {
			case protocol.FileOpList:
				sendResp(protocol.FileTransferResponse{OK: true, Path: remoteWinDir, Entries: []protocol.FileEntry{}})
			case protocol.FileOpMkdir:
				target := filepath.Join(remoteDir, cleanBaseFilename(req.Path))
				_ = os.MkdirAll(target, 0o755)
				sendResp(protocol.FileTransferResponse{OK: true, Path: target})
			case protocol.FileOpUpload:
				var buf bytes.Buffer
				_, _ = io.CopyN(&buf, stream, req.Size)
				dest := filepath.Join(remoteDir, req.Filename)
				_ = os.WriteFile(dest, buf.Bytes(), 0o600)
				sum := sha256.Sum256(buf.Bytes())
				sendResp(protocol.FileTransferResponse{OK: true, Path: remoteWinDir + `\` + req.Filename, Size: req.Size, SHA256: hex.EncodeToString(sum[:])})
			case protocol.FileOpDownload:
				raw, _ := os.ReadFile(filepath.Join(remoteDir, cleanBaseFilename(req.Path)))
				sum := sha256.Sum256(raw)
				sendResp(protocol.FileTransferResponse{OK: true, Path: req.Path, Size: int64(len(raw)), SHA256: hex.EncodeToString(sum[:])})
				_, _ = stream.Write(raw)
			}
		}
	})

	// 4. Start elevated terminal with manual password (even with spoofed username, locked username wins).
	const secretPass = "SuperSecretManualPass!99"
	startRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", adminCookie, map[string]string{
		"privilege":    "elevated",
		"shell":        "powershell",
		"ticket_ref":   "INC-2002",
		"pam_username": "spoofed-user",
		"pam_password": secretPass,
	})
	if startRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for elevated terminal with manual password, got %d: %s", startRec.Code, startRec.Body.String())
	}
	var startOut struct {
		WSPath      string `json:"ws_path"`
		PAMProvider string `json:"pam_provider"`
		PAMAccount  string `json:"pam_account"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &startOut)
	if startOut.PAMProvider != config.PAMProviderManual || startOut.PAMAccount != `CORP\t2-adm1` {
		t.Fatalf("unexpected terminal start PAM metadata: %+v", startOut)
	}

	// Attach WebSocket and verify agent received locked credentials.
	pl := newInMemoryListener()
	ts := &httptest.Server{Listener: pl, Config: &http.Server{Handler: handler}}
	ts.Start()
	defer ts.Close()
	httpClient := &http.Client{Transport: &http.Transport{DialContext: pl.DialContext}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws://in-memory.local"+startOut.WSPath, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: http.Header{"Cookie": []string{adminCookie.Name + "=" + adminCookie.Value}},
	})
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	_, readyBytes, err := ws.Read(ctx)
	if err != nil || !strings.Contains(string(readyBytes), `"type":"ready"`) {
		t.Fatalf("expected ready frame, got %q err=%v", string(readyBytes), err)
	}
	_ = ws.Write(ctx, websocket.MessageText, []byte(`{"type":"stop"}`))
	_, _, _ = ws.Read(ctx)
	_ = ws.Close(websocket.StatusNormalClosure, "done")

	mu.Lock()
	gotTermCred := lastTermCred
	mu.Unlock()
	if gotTermCred == nil || gotTermCred.Domain != "CORP" || gotTermCred.Username != "t2-adm1" || gotTermCred.Password != secretPass {
		t.Fatalf("unexpected credentials delivered to agent TERM_OPEN: %+v", gotTermCred)
	}

	// Verify audit logs contain pam_provider/pam_account and NEVER the secret password.
	logs, err := store.ListAuditLogs(t.Context(), 30, false, "")
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	for _, l := range logs {
		if strings.Contains(l.MetadataJSON, secretPass) {
			t.Fatalf("secret password leaked into audit log %s: %s", l.Action, l.MetadataJSON)
		}
	}

	// 5. Because CacheTTLMinutes=15, POST /files/list & POST /files/upload & POST /files/download reuse cached cred.
	listRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/files/list", adminCookie, map[string]string{"path": remoteWinDir})
	if listRec.Code != http.StatusOK {
		t.Fatalf("POST /files/list expected 200 using cached manual cred, got %d: %s", listRec.Code, listRec.Body.String())
	}
	mu.Lock()
	gotFileCred := lastFileCred
	mu.Unlock()
	if gotFileCred == nil || gotFileCred.Username != "t2-adm1" || gotFileCred.Password != secretPass {
		t.Fatalf("unexpected credentials delivered to agent FILE_REQ: %+v", gotFileCred)
	}

	// Upload + POST download work cleanly with cached cred.
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("dest_dir", remoteWinDir)
	_ = mw.WriteField("ticket_ref", "INC-2003")
	fw, _ := mw.CreateFormFile("file", "pam.txt")
	_, _ = fw.Write([]byte("pam-file-body"))
	_ = mw.Close()
	upReq := httptest.NewRequest(http.MethodPost, "/api/machines/"+m.ID+"/files/upload", &mp)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.AddCookie(adminCookie)
	upRec := httptest.NewRecorder()
	handler.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("POST /files/upload expected 201, got %d: %s", upRec.Code, upRec.Body.String())
	}

	dnRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/files/download", adminCookie, map[string]string{
		"path":       remoteWinDir + `\pam.txt`,
		"ticket_ref": "INC-2003",
	})
	if dnRec.Code != http.StatusOK || dnRec.Body.String() != "pam-file-body" {
		t.Fatalf("POST /files/download expected 200 pam-file-body, got %d: %q", dnRec.Code, dnRec.Body.String())
	}

	// 6. Agent returning ERR_PAM_INVALID_CREDENTIALS clears manual cache immediately (no retry).
	rejectNextFile.Store(true)
	badRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/files/list", adminCookie, map[string]string{"path": remoteWinDir})
	if badRec.Code != http.StatusUnauthorized || !strings.Contains(badRec.Body.String(), protocol.ErrCodePAMInvalidCredentials) {
		t.Fatalf("expected 401 ERR_PAM_INVALID_CREDENTIALS, got %d: %s", badRec.Code, badRec.Body.String())
	}
	stAfterRec := doJSONReq(t, handler, http.MethodGet, "/api/pam/status", adminCookie, nil)
	_ = json.Unmarshal(stAfterRec.Body.Bytes(), &st)
	if st.Cached {
		t.Fatal("expected manual PAM cache cleared after ERR_PAM_INVALID_CREDENTIALS")
	}

	// 7. Unlock via /api/pam/unlock and clear via /api/emergency/kill-all.
	unlockRec := doJSONReq(t, handler, http.MethodPost, "/api/pam/unlock", adminCookie, map[string]string{"password": secretPass})
	if unlockRec.Code != http.StatusOK {
		t.Fatalf("POST /api/pam/unlock expected 200, got %d: %s", unlockRec.Code, unlockRec.Body.String())
	}
	killRec := doJSONReq(t, handler, http.MethodPost, "/api/emergency/kill-all", adminCookie, map[string]string{"reason": "test"})
	if killRec.Code != http.StatusOK {
		t.Fatalf("POST /api/emergency/kill-all expected 200, got %d", killRec.Code)
	}
	stKilledRec := doJSONReq(t, handler, http.MethodGet, "/api/pam/status", adminCookie, nil)
	_ = json.Unmarshal(stKilledRec.Body.Bytes(), &st)
	if st.Cached {
		t.Fatal("expected emergency kill-all to purge manual PAM cache")
	}
}

func TestPAMOpenBaoRetryAndRotationOnFileAndTerminal(t *testing.T) {
	srv, store, hub := newTestServer(t)

	var (
		mu          sync.Mutex
		currentPass = "OldPass-AD-Lag"
		credReads   atomic.Int32
		rotations   atomic.Int32
		rotatedCh   = make(chan struct{}, 4)
	)
	mockBao := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "bao-static-tok" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ldap/static-cred/t2-adm1":
			n := credReads.Add(1)
			mu.Lock()
			if n >= 2 {
				currentPass = "FreshPass-After-Sync"
			}
			pw := currentPass
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"username": "t2-adm1", "password": pw},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ldap/rotate-role/t2-adm1":
			rotations.Add(1)
			rotatedCh <- struct{}{}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	pm, err := NewPAMManager(config.PAMConfig{
		Provider:         config.PAMProviderOpenBao,
		Domain:           "CORP",
		UsernameTemplate: "t2-{{username}}",
		OpenBao: config.PAMOpenBaoConfig{
			URL:                   "https://openbao.test.local:8200",
			MountPath:             "ldap",
			AuthMethod:            "token",
			Token:                 "bao-static-tok",
			RotateOnSessionEnd:    true,
			RotateCooldownSeconds: 0,
			TimeoutSeconds:        5,
		},
	})
	if err != nil {
		t.Fatalf("NewPAMManager: %v", err)
	}
	pm.SetHTTPClient(&http.Client{Transport: handlerRoundTripper{handler: mockBao}})
	srv.SetPAMManager(pm)
	t.Cleanup(pm.Close)

	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "PAM-OPENBAO-PC")
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)

	var fileAttempts atomic.Int32
	attachMockAgentYamux(t, hub, m.ID, func(stream net.Conn) {
		defer func() { _ = stream.Close() }()
		var hdr [4]byte
		if _, err := io.ReadFull(stream, hdr[:]); err != nil || string(hdr[:]) != protocol.StreamMagicFileTransfer {
			return
		}
		env, err := protocol.ReadFrame(stream)
		if err != nil {
			return
		}
		var req protocol.FileTransferRequest
		_ = env.DecodePayload(&req)
		attempt := fileAttempts.Add(1)
		var resp protocol.FileTransferResponse
		if attempt == 1 && req.Credentials != nil && req.Credentials.Password == "OldPass-AD-Lag" {
			resp = protocol.FileTransferResponse{
				OK:    false,
				Code:  protocol.ErrCodePAMInvalidCredentials,
				Error: "simulated AD replication lag",
			}
		} else if req.Credentials != nil && req.Credentials.Password == "FreshPass-After-Sync" {
			resp = protocol.FileTransferResponse{OK: true, Path: `C:\`, Entries: []protocol.FileEntry{}}
		} else {
			resp = protocol.FileTransferResponse{OK: false, Code: "ERR_UNEXPECTED", Error: "unexpected creds"}
		}
		p, _ := json.Marshal(resp)
		_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "FILE_RESP", Timestamp: time.Now().UTC(), Payload: p})
	})

	// Enable elevated terminal + file transfer and seed an active consented session owned by adm1.
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'adm1', 'Admin 1', 'oidc', 'INC-2002', 'OpenBao retry test session', 'attended', 'granted', 'active', 1, 'tok-pam2', 'hmac', ?, ?)`,
		protocol.NewUUID(), m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed active session for adm1: %v", err)
	}
	polRec := doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		ID:                    "global",
		ConsentTimeoutSeconds: 45,
		MaxSessionMinutes:     60,
		AllowTerminal:         true,
		AllowElevatedTerminal: true,
		MaxTerminalMinutes:    15,
		FileTransferMode:      "both",
		MaxFileTransferMB:     50,
	})
	if polRec.Code != http.StatusOK {
		t.Fatalf("PUT policy: %d %s", polRec.Code, polRec.Body.String())
	}

	listRec := doJSONReq(t, handler, http.MethodGet, "/api/machines/"+m.ID+"/files", adminCookie, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected OpenBao retry to succeed with 200 OK, got %d: %s", listRec.Code, listRec.Body.String())
	}
	if fileAttempts.Load() != 2 {
		t.Fatalf("expected exactly 2 agent attempts (1 initial + 1 retry), got %d", fileAttempts.Load())
	}
	select {
	case <-rotatedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected OpenBao role rotation after file RPC release")
	}
	if rotations.Load() == 0 {
		t.Fatal("expected OpenBao rotate-role to be called")
	}
}
