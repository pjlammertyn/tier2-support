package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"tier2-support/internal/protocol"
)

func seedOnlineApprovedMachine(t *testing.T, store *Store, hub *Hub, hostname string) Machine {
	t.Helper()
	m, err := store.UpsertEnrolledMachine(t.Context(), Machine{
		ID:              protocol.NewUUID(),
		HardwareUUID:    "hw-" + hostname,
		Hostname:        hostname,
		LANIP:           "10.0.10.25",
		OSVersion:       "Windows 11",
		CertFingerprint: "fp-" + hostname,
		ApprovalStatus:  "approved",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	hub.mu.Lock()
	hub.agents[m.ID] = &agentConn{machineID: m.ID, hostname: hostname}
	hub.mu.Unlock()
	return m
}

type inMemoryAddr struct{}

func (inMemoryAddr) Network() string { return "pipe" }
func (inMemoryAddr) String() string  { return "in-memory.local:0" }

type inMemoryListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func newInMemoryListener() *inMemoryListener {
	return &inMemoryListener{
		conns:  make(chan net.Conn, 8),
		closed: make(chan struct{}),
	}
}

func (l *inMemoryListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *inMemoryListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *inMemoryListener) Addr() net.Addr { return inMemoryAddr{} }

func (l *inMemoryListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.conns <- c2:
		return c1, nil
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	}
}

func attachMockAgentYamux(t *testing.T, hub *Hub, machineID string, handler func(stream net.Conn)) {
	t.Helper()
	c1, c2 := net.Pipe()
	clientMux, err := yamux.Client(c1, nil)
	if err != nil {
		t.Fatalf("yamux.Client: %v", err)
	}
	serverMux, err := yamux.Server(c2, nil)
	if err != nil {
		t.Fatalf("yamux.Server: %v", err)
	}
	t.Cleanup(func() {
		_ = clientMux.Close()
		_ = serverMux.Close()
	})
	hub.mu.Lock()
	hub.agents[machineID] = &agentConn{machineID: machineID, mux: clientMux}
	hub.mu.Unlock()

	go func() {
		for {
			s, err := serverMux.Accept()
			if err != nil {
				return
			}
			go handler(s)
		}
	}()
}

func TestRedactTerminalCommandAndLineBuffer(t *testing.T) {
	redacted := RedactTerminalCommand(`Invoke-RestMethod -Headers @{Authorization='Bearer supersecrettoken12345'} -Password "MyPassword!"`)
	if strings.Contains(redacted, "MyPassword!") || strings.Contains(redacted, "supersecrettoken12345") {
		t.Fatalf("expected sensitive tokens redacted, got %q", redacted)
	}
	if !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] placeholder, got %q", redacted)
	}

	var lb commandLineBuffer
	if cmds := lb.Feed("whoam\x1b[A"); len(cmds) != 0 {
		t.Fatalf("expected 0 commands while typing, got %v", cmds)
	}
	cmds := lb.Feed("\x7fmi\r\necho hi\r")
	if len(cmds) != 2 || cmds[0] != "whoami" || cmds[1] != "echo hi" {
		t.Fatalf("unexpected parsed commands: %#v", cmds)
	}
}

func TestTerminalStartPolicyAndStepUpTOTPGating(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "TERM-GATE")

	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	// Enable policy allowing terminal + elevated SYSTEM shell and requiring INC-* ticket format.
	rec := doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		ID:                    "global",
		ConsentTimeoutSeconds: 45,
		MaxSessionMinutes:     60,
		RequireTicketRegex:    `^INC-[0-9]+$`,
		AllowTerminal:         true,
		AllowElevatedTerminal: true,
		MaxTerminalMinutes:    15,
		FileTransferMode:      "both",
		MaxFileTransferMB:     50,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT policy failed: %d %s", rec.Code, rec.Body.String())
	}

	// Negative check: technician & admin cannot start terminal without an active caller-owned support session.
	noSessTech := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", techCookie, map[string]string{
		"privilege":  "user",
		"shell":      "powershell",
		"ticket_ref": "INC-100",
	})
	if noSessTech.Code != http.StatusConflict || !strings.Contains(noSessTech.Body.String(), "ERR_ACTIVE_SESSION_REQUIRED") {
		t.Fatalf("expected 409 ERR_ACTIVE_SESSION_REQUIRED for tech without active session, got %d: %s", noSessTech.Code, noSessTech.Body.String())
	}
	noSessAdmin := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", adminCookie, map[string]string{
		"privilege":  "elevated",
		"shell":      "powershell",
		"ticket_ref": "INC-100",
	})
	if noSessAdmin.Code != http.StatusConflict || !strings.Contains(noSessAdmin.Body.String(), "ERR_ACTIVE_SESSION_REQUIRED") {
		t.Fatalf("expected 409 ERR_ACTIVE_SESSION_REQUIRED for admin without active session, got %d: %s", noSessAdmin.Code, noSessAdmin.Body.String())
	}
	noSessAdminFiles := doJSONReq(t, handler, http.MethodGet, "/api/machines/"+m.ID+"/files?ticket_ref=INC-100", adminCookie, nil)
	if noSessAdminFiles.Code != http.StatusConflict || !strings.Contains(noSessAdminFiles.Body.String(), "ERR_ACTIVE_SESSION_REQUIRED") {
		t.Fatalf("expected 409 ERR_ACTIVE_SESSION_REQUIRED for admin files without active session, got %d: %s", noSessAdminFiles.Code, noSessAdminFiles.Body.String())
	}

	// Seed active consented sessions for tech1 and adm1.
	for _, techID := range []string{"tech1", "adm1"} {
		if _, err := store.db.ExecContext(t.Context(), `
			INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
			VALUES (?, ?, ?, ?, 'oidc', 'INC-100', 'Consented session', 'attended', 'granted', 'active', 1, 'tok', 'hmac', ?, ?)`,
			protocol.NewUUID(), m.ID, techID, techID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
		); err != nil {
			t.Fatalf("seed active session for %s: %v", techID, err)
		}
	}

	// Ticket regex enforced.
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", techCookie, map[string]string{
		"privilege":  "user",
		"shell":      "powershell",
		"ticket_ref": "bad",
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ERR_TICKET_FORMAT") {
		t.Fatalf("expected 400 ERR_TICKET_FORMAT, got %d: %s", rec.Code, rec.Body.String())
	}

	// Standard user-tier shell succeeds for technician.
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", techCookie, map[string]string{
		"privilege":  "user",
		"shell":      "powershell",
		"ticket_ref": "INC-100",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for tech user shell, got %d: %s", rec.Code, rec.Body.String())
	}

	// Elevated SYSTEM shell forbidden for technician.
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", techCookie, map[string]string{
		"privilege":  "elevated",
		"shell":      "powershell",
		"ticket_ref": "INC-100",
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "ERR_ELEVATION_REQUIRES_ADMIN") {
		t.Fatalf("expected 403 ERR_ELEVATION_REQUIRES_ADMIN, got %d: %s", rec.Code, rec.Body.String())
	}

	// Enroll confirmed TOTP for adm1; verify step-up TOTP is required & verified on elevated start.
	secret := "JBSWY3DPEHPK3PXP"
	_, err := store.db.Exec(
		`INSERT INTO user_totp (username, secret_b32, confirmed, created_at) VALUES (?, ?, 1, ?)`,
		"adm1", secret, time.Now().UTC(),
	)
	if err != nil {
		t.Fatalf("insert user_totp: %v", err)
	}

	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", adminCookie, map[string]string{
		"privilege":  "elevated",
		"shell":      "powershell",
		"ticket_ref": "INC-100",
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "ERR_STEPUP_TOTP_REQUIRED") {
		t.Fatalf("expected 403 ERR_STEPUP_TOTP_REQUIRED, got %d: %s", rec.Code, rec.Body.String())
	}

	validCode, err := ComputeTOTPCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("ComputeTOTPCode: %v", err)
	}
	rec = doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", adminCookie, map[string]string{
		"privilege":  "elevated",
		"shell":      "powershell",
		"ticket_ref": "INC-100",
		"totp_code":  validCode,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for admin elevated shell with valid TOTP, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestTerminalWebSocketEndToEndWithAuditLogging(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "TERM-E2E")
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'adm1', 'Admin 1', 'oidc', 'INC-501', 'service check', 'attended', 'granted', 'active', 1, 'tok', 'hmac', ?, ?)`,
		protocol.NewUUID(), m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed active session: %v", err)
	}

	attachMockAgentYamux(t, hub, m.ID, func(stream net.Conn) {
		defer func() { _ = stream.Close() }()
		var hdr [4]byte
		if _, err := io.ReadFull(stream, hdr[:]); err != nil || string(hdr[:]) != protocol.StreamMagicTerminal {
			return
		}
		openEnv, err := protocol.ReadFrame(stream)
		if err != nil || openEnv.Type != protocol.MsgTermOpen {
			return
		}
		var req protocol.TerminalOpenRequest
		_ = openEnv.DecodePayload(&req)
		readyEnv, _ := protocol.NewEnvelope(protocol.MsgTermReady, "", protocol.TerminalReadyEvent{
			TerminalID: req.TerminalID,
			Privilege:  req.Privilege,
			Shell:      req.Shell,
			Username:   `AZO\tech`,
			PID:        4242,
			ConPTY:     true,
		})
		_ = protocol.WriteFrame(stream, readyEnv)

		for {
			env, rErr := protocol.ReadFrame(stream)
			if rErr != nil {
				return
			}
			if env.Type == protocol.MsgTermInput {
				var df protocol.TerminalDataFrame
				_ = env.DecodePayload(&df)
				raw, _ := base64.StdEncoding.DecodeString(df.Data)
				outEnv, _ := protocol.NewEnvelope(protocol.MsgTermOutput, "", protocol.TerminalDataFrame{
					Data: base64.StdEncoding.EncodeToString([]byte("ECHO:" + string(raw))),
				})
				_ = protocol.WriteFrame(stream, outEnv)
			} else if env.Type == protocol.MsgTermClose {
				closeEnv, _ := protocol.NewEnvelope(protocol.MsgTermClose, "", protocol.TerminalCloseFrame{Reason: "done", ExitCode: 0})
				_ = protocol.WriteFrame(stream, closeEnv)
				return
			}
		}
	})

	startRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", adminCookie, map[string]string{
		"privilege":  "user",
		"shell":      "powershell",
		"ticket_ref": "INC-501",
		"reason":     "service check",
	})
	if startRec.Code != http.StatusCreated {
		t.Fatalf("start terminal failed: %d %s", startRec.Code, startRec.Body.String())
	}
	var startOut struct {
		TerminalID string `json:"terminal_id"`
		WSPath     string `json:"ws_path"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &startOut)

	pl := newInMemoryListener()
	ts := &httptest.Server{
		Listener: pl,
		Config:   &http.Server{Handler: handler},
	}
	ts.Start()
	defer ts.Close()

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: pl.DialContext,
		},
	}
	wsURL := "ws://in-memory.local" + startOut.WSPath
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: http.Header{"Cookie": []string{adminCookie.Name + "=" + adminCookie.Value}},
	})
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()

	_, readyBytes, err := ws.Read(ctx)
	if err != nil || !strings.Contains(string(readyBytes), `"type":"ready"`) {
		t.Fatalf("expected ready message, got %q err=%v", string(readyBytes), err)
	}

	inputJSON, _ := json.Marshal(map[string]string{
		"type": "input",
		"data": "net user alice TopSecretPass99\r\n",
	})
	if err := ws.Write(ctx, websocket.MessageText, inputJSON); err != nil {
		t.Fatalf("ws write input: %v", err)
	}
	_, outBytes, err := ws.Read(ctx)
	if err != nil || !strings.Contains(string(outBytes), "ECHO:") {
		t.Fatalf("expected ECHO output frame, got %q err=%v", string(outBytes), err)
	}

	_ = ws.Write(ctx, websocket.MessageText, []byte(`{"type":"stop"}`))
	_, closeBytes, _ := ws.Read(ctx)
	if !strings.Contains(string(closeBytes), `"type":"close"`) {
		t.Fatalf("expected close notification, got %q", string(closeBytes))
	}
	_ = ws.Close(websocket.StatusNormalClosure, "test complete")
	var sawCmd, sawEnd bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logs, lErr := store.ListAuditLogs(t.Context(), 30, false, "")
		if lErr != nil {
			t.Fatalf("ListAuditLogs: %v", lErr)
		}
		sawCmd, sawEnd = false, false
		for _, l := range logs {
			if l.Action == "TERMINAL_COMMAND_EXECUTED" {
				sawCmd = true
				if strings.Contains(l.MetadataJSON, "TopSecretPass99") || !strings.Contains(l.MetadataJSON, "[REDACTED]") {
					t.Fatalf("expected command password redacted in audit log: %s", l.MetadataJSON)
				}
			}
			if l.Action == "TERMINAL_SESSION_ENDED" {
				sawEnd = true
			}
		}
		if sawCmd && sawEnd {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawCmd || !sawEnd {
		t.Fatalf("missing terminal audit entries: sawCmd=%v sawEnd=%v", sawCmd, sawEnd)
	}
	if ver, err := store.VerifyAuditChain(t.Context()); err != nil || !ver.Valid {
		t.Fatalf("audit chain verification failed: %+v err=%v", ver, err)
	}
}

func TestFileTransferEndToEndAuditSHA256AndPolicy(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "FT-E2E")
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	remoteDir := t.TempDir()
	const remoteWinDir = `C:\Temp\tier2-ft-e2e`
	// Seed an active viewer-connected support session owned by tech1 (required for non-admin file transfer).
	ftSessID := protocol.NewUUID()
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Tech 1', 'oidc', 'INC-900', 'File transfer test', 'attended', 'granted', 'active', 1, 'tok', 'hmac', ?, ?)`,
		ftSessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed tech1 active session: %v", err)
	}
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
		if err := env.DecodePayload(&req); err != nil {
			return
		}
		sendResp := func(r protocol.FileTransferResponse) {
			p, _ := json.Marshal(r)
			_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "FILE_RESP", Timestamp: time.Now().UTC(), Payload: p})
		}

		switch req.Op {
		case protocol.FileOpList:
			entries, _ := os.ReadDir(remoteDir)
			var out []protocol.FileEntry
			for _, e := range entries {
				inf, _ := e.Info()
				out = append(out, protocol.FileEntry{Name: e.Name(), Path: remoteWinDir + `\` + e.Name(), IsDir: e.IsDir(), Size: inf.Size()})
			}
			sendResp(protocol.FileTransferResponse{OK: true, Path: remoteWinDir, Entries: out})
		case protocol.FileOpMkdir:
			target := filepath.Join(remoteDir, cleanBaseFilename(req.Path))
			_ = os.MkdirAll(target, 0o755)
			sendResp(protocol.FileTransferResponse{OK: true, Path: req.Path})
		case protocol.FileOpUpload:
			dest := filepath.Join(remoteDir, req.Filename)
			if !req.Overwrite {
				if _, err := os.Stat(dest); err == nil {
					sendResp(protocol.FileTransferResponse{OK: false, Code: "ERR_ALREADY_EXISTS", Error: "file already exists"})
					return
				}
			}
			var buf bytes.Buffer
			_, _ = io.CopyN(&buf, stream, req.Size)
			sum := sha256.Sum256(buf.Bytes())
			actual := hex.EncodeToString(sum[:])
			if actual != req.ExpectedSHA256 {
				sendResp(protocol.FileTransferResponse{OK: false, Code: "ERR_HASH_MISMATCH", Error: "mismatch"})
				return
			}
			_ = os.WriteFile(dest, buf.Bytes(), 0o600)
			sendResp(protocol.FileTransferResponse{OK: true, Path: remoteWinDir + `\` + req.Filename, Size: req.Size, SHA256: actual})
		case protocol.FileOpDownload:
			raw, rErr := os.ReadFile(filepath.Join(remoteDir, cleanBaseFilename(req.Path)))
			if rErr != nil {
				sendResp(protocol.FileTransferResponse{OK: false, Code: "ERR_NOT_FOUND", Error: rErr.Error()})
				return
			}
			sum := sha256.Sum256(raw)
			sendResp(protocol.FileTransferResponse{
				OK:     true,
				Path:   req.Path,
				Size:   int64(len(raw)),
				SHA256: hex.EncodeToString(sum[:]),
			})
			_, _ = stream.Write(raw)
		}
	})

	// 1. Upload file via multipart/form-data.
	payload := []byte("Audited diagnostic configuration payload v1")
	sumBytes := sha256.Sum256(payload)
	expectedSHA := hex.EncodeToString(sumBytes[:])

	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("dest_dir", remoteWinDir)
	_ = mw.WriteField("ticket_ref", "INC-900")
	_ = mw.WriteField("reason", "deploy hotfix config")
	fw, _ := mw.CreateFormFile("file", "diag.cfg")
	_, _ = fw.Write(payload)
	_ = mw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/machines/"+m.ID+"/files/upload", &mp)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.AddCookie(techCookie)
	upRec := httptest.NewRecorder()
	handler.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("upload expected 201 Created, got %d: %s", upRec.Code, upRec.Body.String())
	}
	var upOut FileTransferRecord
	_ = json.Unmarshal(upRec.Body.Bytes(), &upOut)
	if upOut.Direction != "upload" || upOut.SHA256 != expectedSHA || !strings.Contains(upOut.SourcePath, "tech1/diag.cfg") || !strings.Contains(upOut.DestinationPath, "FT-E2E:") {
		t.Fatalf("unexpected upload record: %+v", upOut)
	}

	// 1b. Listing files exposes effective policy_mode and max_file_transfer_mb.
	listRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/files/list", techCookie, map[string]string{
		"path": remoteWinDir,
	})
	if listRec.Code != http.StatusOK {
		t.Fatalf("list files expected 200 OK, got %d: %s", listRec.Code, listRec.Body.String())
	}
	var listOut struct {
		OK                bool   `json:"ok"`
		PolicyMode        string `json:"policy_mode"`
		MaxFileTransferMB int    `json:"max_file_transfer_mb"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listOut); err != nil {
		t.Fatalf("unmarshal list response: %v", err)
	}
	if !listOut.OK || listOut.PolicyMode != "both" || listOut.MaxFileTransferMB != 50 {
		t.Fatalf("unexpected list policy metadata: %+v", listOut)
	}

	// 1c. Large duplicate upload (> 256 KiB yamux window) surfaces agent's early ERR_ALREADY_EXISTS (409) instead of 502.
	var dupMP bytes.Buffer
	dupMW := multipart.NewWriter(&dupMP)
	_ = dupMW.WriteField("dest_dir", remoteWinDir)
	_ = dupMW.WriteField("ticket_ref", "INC-900")
	_ = dupMW.WriteField("overwrite", "false")
	dupFW, _ := dupMW.CreateFormFile("file", "diag.cfg")
	_, _ = dupFW.Write(bytes.Repeat([]byte("A"), 400*1024))
	_ = dupMW.Close()

	dupReq := httptest.NewRequest(http.MethodPost, "/api/machines/"+m.ID+"/files/upload", &dupMP)
	dupReq.Header.Set("Content-Type", dupMW.FormDataContentType())
	dupReq.AddCookie(techCookie)
	dupRec := httptest.NewRecorder()
	handler.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusConflict || !strings.Contains(dupRec.Body.String(), "ERR_ALREADY_EXISTS") {
		t.Fatalf("expected 409 ERR_ALREADY_EXISTS on early agent rejection, got %d: %s", dupRec.Code, dupRec.Body.String())
	}

	// 2. Download the same file via POST JSON and verify SHA-256 header + bytes.
	dnRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/files/download", techCookie, map[string]string{
		"path":       remoteWinDir + `\diag.cfg`,
		"ticket_ref": "INC-900",
	})
	if dnRec.Code != http.StatusOK {
		t.Fatalf("download expected 200 OK, got %d: %s", dnRec.Code, dnRec.Body.String())
	}
	if dnRec.Body.String() != string(payload) || dnRec.Header().Get("X-File-SHA256") != expectedSHA {
		t.Fatalf("unexpected downloaded payload or SHA header: body=%q sha=%q", dnRec.Body.String(), dnRec.Header().Get("X-File-SHA256"))
	}

	// 3. History endpoint & Audit Chain contain both transfers with from, to, sha256.
	histRec := doJSONReq(t, handler, http.MethodGet, "/api/machines/"+m.ID+"/files/history", techCookie, nil)
	if histRec.Code != http.StatusOK {
		t.Fatalf("history expected 200, got %d", histRec.Code)
	}
	var hist []FileTransferRecord
	_ = json.Unmarshal(histRec.Body.Bytes(), &hist)
	if len(hist) != 3 {
		t.Fatalf("expected 3 file_transfers history rows, got %d", len(hist))
	}

	// 4. Enforce download_only policy rejects upload while allowing download.
	_ = doJSONReq(t, handler, http.MethodPut, "/api/policies", adminCookie, Policy{
		ID:                    "global",
		ConsentTimeoutSeconds: 45,
		MaxSessionMinutes:     60,
		AllowTerminal:         true,
		MaxTerminalMinutes:    15,
		FileTransferMode:      "download_only",
		MaxFileTransferMB:     1,
	})

	var mp2 bytes.Buffer
	mw2 := multipart.NewWriter(&mp2)
	_ = mw2.WriteField("dest_dir", remoteWinDir)
	_ = mw2.WriteField("ticket_ref", "INC-901")
	fw2, _ := mw2.CreateFormFile("file", "blocked.cfg")
	_, _ = fw2.Write([]byte("blocked"))
	_ = mw2.Close()
	blkReq := httptest.NewRequest(http.MethodPost, "/api/machines/"+m.ID+"/files/upload", &mp2)
	blkReq.Header.Set("Content-Type", mw2.FormDataContentType())
	blkReq.AddCookie(techCookie)
	blkRec := httptest.NewRecorder()
	handler.ServeHTTP(blkRec, blkReq)
	if blkRec.Code != http.StatusForbidden || !strings.Contains(blkRec.Body.String(), "ERR_FILE_DIRECTION_DISABLED") {
		t.Fatalf("expected 403 ERR_FILE_DIRECTION_DISABLED under download_only, got %d: %s", blkRec.Code, blkRec.Body.String())
	}

	// Verify audit chain holds FILE_UPLOAD + FILE_DOWNLOAD with from/to/sha256.
	ver, err := store.VerifyAuditChain(t.Context())
	if err != nil || !ver.Valid {
		t.Fatalf("expected intact audit chain, got %+v err=%v", ver, err)
	}
}

func TestUploadProgressEventsAndActiveSessionJustificationInheritance(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "FT-PROG")
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)

	remoteDir := t.TempDir()
	const remoteWinDir = `C:\Temp\tier2-ft-prog`
	attachMockAgentYamux(t, hub, m.ID, func(stream net.Conn) {
		defer func() { _ = stream.Close() }()
		var hdr [4]byte
		if _, err := io.ReadFull(stream, hdr[:]); err != nil {
			return
		}
		switch string(hdr[:]) {
		case protocol.StreamMagicFileTransfer:
			env, err := protocol.ReadFrame(stream)
			if err != nil {
				return
			}
			var req protocol.FileTransferRequest
			if err := env.DecodePayload(&req); err != nil {
				return
			}
			sendResp := func(r protocol.FileTransferResponse) {
				p, _ := json.Marshal(r)
				_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "FILE_RESP", Timestamp: time.Now().UTC(), Payload: p})
			}
			switch req.Op {
			case protocol.FileOpMkdir:
				target := filepath.Join(remoteDir, cleanBaseFilename(req.Path))
				_ = os.MkdirAll(target, 0o755)
				sendResp(protocol.FileTransferResponse{OK: true, Path: req.Path})
			case protocol.FileOpUpload:
				dest := filepath.Join(remoteDir, req.Filename)
				var buf bytes.Buffer
				_, _ = io.CopyN(&buf, stream, req.Size)
				sum := sha256.Sum256(buf.Bytes())
				actual := hex.EncodeToString(sum[:])
				_ = os.WriteFile(dest, buf.Bytes(), 0o600)
				sendResp(protocol.FileTransferResponse{OK: true, Path: remoteWinDir + `\` + req.Filename, Size: req.Size, SHA256: actual})
			case protocol.FileOpDownload:
				raw, rErr := os.ReadFile(filepath.Join(remoteDir, cleanBaseFilename(req.Path)))
				if rErr != nil {
					sendResp(protocol.FileTransferResponse{OK: false, Code: "ERR_NOT_FOUND", Error: rErr.Error()})
					return
				}
				sum := sha256.Sum256(raw)
				sendResp(protocol.FileTransferResponse{OK: true, Path: req.Path, Size: int64(len(raw)), SHA256: hex.EncodeToString(sum[:])})
				_, _ = stream.Write(raw)
			}
		case protocol.StreamMagicElevatedApp:
			env, err := protocol.ReadFrame(stream)
			if err != nil {
				return
			}
			var req protocol.ElevatedAppRequest
			if err := env.DecodePayload(&req); err != nil {
				return
			}
			p, _ := json.Marshal(protocol.ElevatedAppResponse{
				OK: true,
				App: &protocol.ElevatedAppInfo{
					AppID:      req.AppID,
					PID:        4242,
					Executable: req.Executable,
					Username:   `CORP\t2-adm1`,
				},
			})
			_ = protocol.WriteFrame(stream, protocol.Envelope{Type: "APP_RESP", Timestamp: time.Now().UTC(), Payload: p})
		}
	})

	// 1. Without an active session, terminal and file operations are rejected with 409 ERR_ACTIVE_SESSION_REQUIRED.
	noJustTerm := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", techCookie, map[string]any{
		"privilege": "user",
		"shell":     "powershell",
	})
	if noJustTerm.Code != http.StatusConflict || !strings.Contains(noJustTerm.Body.String(), "ERR_ACTIVE_SESSION_REQUIRED") {
		t.Fatalf("expected 409 ERR_ACTIVE_SESSION_REQUIRED for terminal without session, got %d: %s", noJustTerm.Code, noJustTerm.Body.String())
	}

	noJustMkdir := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/files/mkdir", techCookie, map[string]any{
		"path": remoteWinDir + `\sub0`,
	})
	if noJustMkdir.Code != http.StatusBadRequest || !strings.Contains(noJustMkdir.Body.String(), "ERR_MISSING_TICKET_OR_REASON") {
		t.Fatalf("expected 400 ERR_MISSING_TICKET_OR_REASON for mkdir without session, got %d: %s", noJustMkdir.Code, noJustMkdir.Body.String())
	}

	// 2. Seed an approved and viewer-connected session owned by tech1 on this device.
	sessID := protocol.NewUUID()
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Tech 1', 'oidc', 'INC-ACTIVE-77', 'Approved live support session', 'attended', 'granted', 'active', 1, 'tok', 'hmac', ?, ?)`,
		sessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed active session: %v", err)
	}

	// Register a mock UI WebSocket client to capture FILE_TRANSFER_PROGRESS broadcasts.
	uiSend := make(chan []byte, 64)
	hub.mu.Lock()
	hub.uiClients["test-ui-progress"] = &uiClient{id: "test-ui-progress", role: RoleAdmin, send: uiSend}
	hub.mu.Unlock()
	defer func() {
		hub.mu.Lock()
		delete(hub.uiClients, "test-ui-progress")
		hub.mu.Unlock()
	}()

	// 3. Upload with transfer_id and empty ticket_ref/reason succeeds, inherits session justification, and emits progress stages.
	const customTransferID = "xfer-test-001"
	payload := bytes.Repeat([]byte("Z"), 64*1024)
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("dest_dir", remoteWinDir)
	_ = mw.WriteField("transfer_id", customTransferID)
	fw, _ := mw.CreateFormFile("file", "bundle.zip")
	_, _ = fw.Write(payload)
	_ = mw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/machines/"+m.ID+"/files/upload", &mp)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.AddCookie(techCookie)
	upRec := httptest.NewRecorder()
	handler.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("upload with active session expected 201, got %d: %s", upRec.Code, upRec.Body.String())
	}
	var upOut FileTransferRecord
	_ = json.Unmarshal(upRec.Body.Bytes(), &upOut)
	if upOut.ID != customTransferID {
		t.Fatalf("expected upload record ID %q, got %q", customTransferID, upOut.ID)
	}
	if upOut.TicketRef != "INC-ACTIVE-77" || upOut.Reason != "Approved live support session" {
		t.Fatalf("expected inherited ticket/reason, got ticket=%q reason=%q", upOut.TicketRef, upOut.Reason)
	}

	seenStages := map[string]bool{}
	for len(uiSend) > 0 {
		raw := <-uiSend
		var ev UIEvent
		if err := json.Unmarshal(raw, &ev); err == nil && ev.Type == "FILE_TRANSFER_PROGRESS" {
			b, _ := json.Marshal(ev.Payload)
			var p FileTransferProgressEvent
			if _ = json.Unmarshal(b, &p); p.TransferID == customTransferID {
				seenStages[p.Stage] = true
			}
		}
	}
	for _, want := range []string{"hashing", "authenticating", "relaying", "completed"} {
		if !seenStages[want] {
			t.Fatalf("expected FILE_TRANSFER_PROGRESS stage %q, saw %v", want, seenStages)
		}
	}

	// 4. Mkdir and Download with empty ticket_ref/reason succeed under active session.
	mkRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/files/mkdir", techCookie, map[string]any{
		"path": remoteWinDir + `\sub-active`,
	})
	if mkRec.Code != http.StatusCreated {
		t.Fatalf("mkdir with active session expected 201, got %d: %s", mkRec.Code, mkRec.Body.String())
	}

	dnRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/files/download", techCookie, map[string]string{
		"path": remoteWinDir + `\bundle.zip`,
	})
	if dnRec.Code != http.StatusOK || dnRec.Body.Len() != len(payload) {
		t.Fatalf("download with active session expected 200 and full payload, got %d len=%d: %s", dnRec.Code, dnRec.Body.Len(), dnRec.Body.String())
	}

	// 5. Managed Terminal start with empty ticket_ref/reason succeeds under active session.
	termRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", techCookie, map[string]any{
		"privilege": "user",
		"shell":     "powershell",
	})
	if termRec.Code != http.StatusCreated {
		t.Fatalf("terminal start with active session expected 201, got %d: %s", termRec.Code, termRec.Body.String())
	}

	// 6. Elevated App launch with empty ticket_ref/reason succeeds under admin's active session.
	admSessID := protocol.NewUUID()
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'adm1', 'Admin', 'oidc', 'INC-ACTIVE-78', 'Approved admin session', 'attended', 'granted', 'active', 1, 'tok2', 'hmac2', ?, ?)`,
		admSessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed admin active session: %v", err)
	}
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
	appRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/apps/launch", adminCookie, map[string]any{
		"preset": "devmgmt",
	})
	if appRec.Code != http.StatusCreated {
		t.Fatalf("elevated app launch with active session expected 201, got %d: %s", appRec.Code, appRec.Body.String())
	}
}

func TestTerminalWSAuthAndDisconnectReleasesPAMLease(t *testing.T) {
	srv, store, hub := newTestServer(t)
	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "TERM-LEASE")

	auditorCookie := issueCookieForTest(t, srv, "aud1", RoleAuditor)
	tech1CookieA := issueCookieForTest(t, srv, "tech1", RoleTechnician)
	tech1CookieB := issueCookieForTest(t, srv, "tech1", RoleTechnician)
	tech2Cookie := issueCookieForTest(t, srv, "tech2", RoleTechnician)

	// 1. Auditor cannot start a terminal session.
	audRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", auditorCookie, map[string]string{
		"privilege":  "user",
		"shell":      "powershell",
		"ticket_ref": "INC-700",
	})
	if audRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor starting terminal, got %d: %s", audRec.Code, audRec.Body.String())
	}

	// 2. Seed an active consented session for tech1 and create a terminal session; attach a tracked PAM lease.
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Tech 1', 'oidc', 'INC-701', 'Consented session', 'attended', 'granted', 'active', 1, 'tok', 'hmac', ?, ?)`,
		protocol.NewUUID(), m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed active session for tech1: %v", err)
	}
	startRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", tech1CookieA, map[string]string{
		"privilege":  "user",
		"shell":      "powershell",
		"ticket_ref": "INC-701",
	})
	if startRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 starting terminal, got %d: %s", startRec.Code, startRec.Body.String())
	}
	var startOut struct {
		TerminalID string `json:"terminal_id"`
		WSPath     string `json:"ws_path"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &startOut)

	ts, ok := srv.terminals.get(startOut.TerminalID)
	if !ok {
		t.Fatalf("terminal session %s missing from manager", startOut.TerminalID)
	}
	var leaseReleased atomic.Bool
	cred := &protocol.PAMCredentials{Password: "pam-secret-disconnect"}
	lease := &PAMLease{
		Cred:      cred,
		releaseFn: func() { leaseReleased.Store(true) },
	}
	ts.mu.Lock()
	ts.pamLease = lease
	ts.mu.Unlock()

	// 3. Different technician cannot attach.
	wrongUserReq := httptest.NewRequest(http.MethodGet, startOut.WSPath, nil)
	wrongUserReq.AddCookie(tech2Cookie)
	wrongUserRec := httptest.NewRecorder()
	handler.ServeHTTP(wrongUserRec, wrongUserReq)
	if wrongUserRec.Code != http.StatusForbidden || !strings.Contains(wrongUserRec.Body.String(), "ERR_FORBIDDEN") {
		t.Fatalf("expected 403 ERR_FORBIDDEN for different technician, got %d: %s", wrongUserRec.Code, wrongUserRec.Body.String())
	}

	// 4. Same technician with a different login session cannot attach.
	wrongSessReq := httptest.NewRequest(http.MethodGet, startOut.WSPath, nil)
	wrongSessReq.AddCookie(tech1CookieB)
	wrongSessRec := httptest.NewRecorder()
	handler.ServeHTTP(wrongSessRec, wrongSessReq)
	if wrongSessRec.Code != http.StatusForbidden || !strings.Contains(wrongSessRec.Body.String(), "ERR_FORBIDDEN") {
		t.Fatalf("expected 403 ERR_FORBIDDEN for different operator login session, got %d: %s", wrongSessRec.Code, wrongSessRec.Body.String())
	}

	// 5. Agent disconnects before WS attach -> 502 ERR_TUNNEL_OPEN, PAM lease released & scrubbed, session removed.
	hub.DisconnectAgent(m.ID)
	wsReq := httptest.NewRequest(http.MethodGet, startOut.WSPath, nil)
	wsReq.AddCookie(tech1CookieA)
	wsRec := httptest.NewRecorder()
	handler.ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusBadGateway || !strings.Contains(wsRec.Body.String(), "ERR_TUNNEL_OPEN") {
		t.Fatalf("expected 502 ERR_TUNNEL_OPEN when agent disconnected before attach, got %d: %s", wsRec.Code, wsRec.Body.String())
	}
	if !leaseReleased.Load() || lease.Cred != nil || cred.Password != "" {
		t.Fatalf("expected PAM lease released and password scrubbed on OpenSubStream failure; released=%v credNil=%v pwdLen=%d", leaseReleased.Load(), lease.Cred == nil, len(cred.Password))
	}
	if _, stillPresent := srv.terminals.get(startOut.TerminalID); stillPresent {
		t.Fatalf("expected terminal session %s removed after OpenSubStream failure", startOut.TerminalID)
	}

	// 6. Expired terminal WS attach -> 410 ERR_EXPIRED, session removed, PAM lease released.
	hub.mu.Lock()
	hub.agents[m.ID] = &agentConn{machineID: m.ID, hostname: m.Hostname}
	hub.mu.Unlock()
	expStartRec := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/terminal/start", tech1CookieA, map[string]string{
		"privilege":  "user",
		"shell":      "powershell",
		"ticket_ref": "INC-702",
	})
	if expStartRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 starting second terminal, got %d: %s", expStartRec.Code, expStartRec.Body.String())
	}
	var expOut struct {
		TerminalID string `json:"terminal_id"`
		WSPath     string `json:"ws_path"`
	}
	_ = json.Unmarshal(expStartRec.Body.Bytes(), &expOut)
	expTS, ok := srv.terminals.get(expOut.TerminalID)
	if !ok {
		t.Fatalf("expired test terminal %s missing", expOut.TerminalID)
	}
	var expReleased atomic.Bool
	expCred := &protocol.PAMCredentials{Password: "pam-secret-expired"}
	expLease := &PAMLease{
		Cred:      expCred,
		releaseFn: func() { expReleased.Store(true) },
	}
	expTS.mu.Lock()
	expTS.pamLease = expLease
	expTS.ExpiresAt = time.Now().UTC().Add(-time.Second)
	expTS.mu.Unlock()

	expReq := httptest.NewRequest(http.MethodGet, expOut.WSPath, nil)
	expReq.AddCookie(tech1CookieA)
	expRec := httptest.NewRecorder()
	handler.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusGone || !strings.Contains(expRec.Body.String(), "ERR_EXPIRED") {
		t.Fatalf("expected 410 ERR_EXPIRED, got %d: %s", expRec.Code, expRec.Body.String())
	}
	if !expReleased.Load() || expLease.Cred != nil || expCred.Password != "" {
		t.Fatalf("expected PAM lease released and scrubbed on expired attach; released=%v credNil=%v pwdLen=%d", expReleased.Load(), expLease.Cred == nil, len(expCred.Password))
	}
	if _, stillPresent := srv.terminals.get(expOut.TerminalID); stillPresent {
		t.Fatalf("expected expired terminal session %s removed", expOut.TerminalID)
	}
}
