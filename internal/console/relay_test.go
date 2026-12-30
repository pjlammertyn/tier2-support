package console

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tier2-support/internal/protocol"
)

func TestRewriteSDPBody(t *testing.T) {
	sdp := "v=0\r\n" +
		"o=- 123 2 IN IP4 127.0.0.1\r\n" +
		"c=IN IP4 192.168.1.50\r\n" +
		"a=ice-ufrag:tail123\r\n" +
		"a=candidate:1 1 udp 2122260223 192.168.1.50 51234 typ host\r\n" +
		"a=candidate:2 1 tcp 1518280447 192.168.1.50 9 typ host tcptype active\r\n"

	out, ufrag, changed := RewriteSDPBody([]byte(sdp), "application/sdp", "10.0.50.10", 3478)
	if !changed {
		t.Fatal("expected SDP to be rewritten")
	}
	if ufrag != "tail123" {
		t.Fatalf("expected ufrag tail123, got %q", ufrag)
	}
	got := string(out)
	if !strings.Contains(got, "c=IN IP4 10.0.50.10") {
		t.Fatalf("expected rewritten connection IP in SDP:\n%s", got)
	}
	if !strings.Contains(got, "10.0.50.10 3478 typ host") {
		t.Fatalf("expected rewritten candidate IP:port in SDP:\n%s", got)
	}
	if strings.Contains(got, " tcp ") {
		t.Fatalf("expected TCP candidates stripped from SDP:\n%s", got)
	}
}

type sentPacket struct {
	data []byte
	addr *net.UDPAddr
}

type mockUDPWriter struct {
	packets []sentPacket
}

func (m *mockUDPWriter) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	cp := append([]byte(nil), b...)
	m.packets = append(m.packets, sentPacket{data: cp, addr: addr})
	return len(b), nil
}

func TestSinglePortUDP3478Demux(t *testing.T) {
	store := openTestStore(t)
	relay := NewRelay(store, "127.0.0.1", 3478)

	// Verify real socket bind + clean shutdown.
	ctx, cancel := context.WithCancel(context.Background())
	relayAddr, err := relay.StartUDPServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartUDPServer: %v", err)
	}
	if relayAddr == nil {
		t.Fatal("expected non-nil UDP bind address")
	}
	cancel()

	sessionID := protocol.NewUUID()
	hmacKey := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	if err := relay.RegisterSession(Session{
		ID:           sessionID,
		MachineID:    "m1",
		TechnicianID: "tech1",
		RelayHMACKey: hmacKey,
		ICEUfrag:     "tailUfrag",
		ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}

	writer := &mockUDPWriter{}
	agentSrc := &net.UDPAddr{IP: net.ParseIP("10.0.10.20"), Port: 51001}
	browserSrc := &net.UDPAddr{IP: net.ParseIP("10.0.20.30"), Port: 52002}

	uuidBytes, _ := protocol.ParseUUIDBytes(sessionID)

	// 1. Forged HMAC register frame must be ignored.
	badReg := protocol.EncodeUDPFrame(protocol.FrameTypeRegister, uuidBytes, []byte("wrong-key"), protocol.EncodeRegisterPayload(time.Now().UTC()))
	relay.HandleUDPPacket(writer, agentSrc, badReg)
	relay.mu.RLock()
	if relay.routes[sessionID].AgentAddr != nil {
		relay.mu.RUnlock()
		t.Fatal("forged HMAC register frame must not bind AgentAddr")
	}
	relay.mu.RUnlock()

	// 2. Valid T2SP Register frame binds AgentAddr.
	reg := protocol.EncodeUDPFrame(protocol.FrameTypeRegister, uuidBytes, []byte(hmacKey), protocol.EncodeRegisterPayload(time.Now().UTC()))
	relay.HandleUDPPacket(writer, agentSrc, reg)
	relay.mu.RLock()
	if got := relay.routes[sessionID].AgentAddr; got == nil || got.String() != agentSrc.String() {
		relay.mu.RUnlock()
		t.Fatalf("expected AgentAddr %s, got %v", agentSrc, got)
	}
	relay.mu.RUnlock()

	// 3. Browser STUN Binding Request with USERNAME="tailUfrag:browserUfrag" binds BrowserAddr and forwards signed FrameTypeMedia to AgentAddr.
	uname := []byte("tailUfrag:browserUfrag")
	pad := (4 - len(uname)%4) % 4
	attrLen := 4 + len(uname) + pad
	stunPkt := make([]byte, 20+attrLen)
	binary.BigEndian.PutUint16(stunPkt[0:2], 0x0001)
	binary.BigEndian.PutUint16(stunPkt[2:4], uint16(attrLen))
	binary.BigEndian.PutUint32(stunPkt[4:8], 0x2112A442)
	binary.BigEndian.PutUint16(stunPkt[20:22], 0x0006)
	binary.BigEndian.PutUint16(stunPkt[22:24], uint16(len(uname)))
	copy(stunPkt[24:], uname)

	relay.HandleUDPPacket(writer, browserSrc, stunPkt)
	if len(writer.packets) != 1 {
		t.Fatalf("expected 1 relayed packet to agent, got %d", len(writer.packets))
	}
	if writer.packets[0].addr.String() != agentSrc.String() {
		t.Fatalf("expected destination %s, got %s", agentSrc, writer.packets[0].addr)
	}
	frame, err := protocol.DecodeUDPFrame(writer.packets[0].data)
	if err != nil {
		t.Fatalf("DecodeUDPFrame: %v", err)
	}
	if err := frame.VerifyHMAC([]byte(hmacKey)); err != nil {
		t.Fatalf("VerifyHMAC: %v", err)
	}
	seq, gotSTUN, err := protocol.DecodeMediaPayload(frame.Payload)
	if err != nil {
		t.Fatalf("DecodeMediaPayload: %v", err)
	}
	if seq != 1 || string(gotSTUN) != string(stunPkt) {
		t.Fatalf("relayed browser STUN payload mismatch: seq=%d len=%d", seq, len(gotSTUN))
	}

	// 4. Agent FrameTypeMedia unwraps and forwards raw DTLS-SRTP payload to BrowserAddr.
	dtlsPayload := []byte("dtls-srtp-packet")
	mediaFrame := protocol.EncodeUDPFrame(protocol.FrameTypeMedia, uuidBytes, []byte(hmacKey), protocol.EncodeMediaPayload(1, dtlsPayload))
	relay.HandleUDPPacket(writer, agentSrc, mediaFrame)
	if len(writer.packets) != 2 {
		t.Fatalf("expected 2nd relayed packet to browser, got %d", len(writer.packets))
	}
	if writer.packets[1].addr.String() != browserSrc.String() {
		t.Fatalf("expected browser destination %s, got %s", browserSrc, writer.packets[1].addr)
	}
	if string(writer.packets[1].data) != string(dtlsPayload) {
		t.Fatalf("expected %q, got %q", dtlsPayload, writer.packets[1].data)
	}
}

type pipeOpener struct {
	handler http.Handler
}

func (p pipeOpener) OpenHTTPStream(_ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer func() { _ = c2.Close() }()
		req, err := http.ReadRequest(bufio.NewReader(c2))
		if err != nil {
			return
		}
		rec := httptest.NewRecorder()
		p.handler.ServeHTTP(rec, req)
		if req.Body != nil {
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
		}
		resp := rec.Result()
		_ = resp.Write(c2)
	}()
	return c1, nil
}

func TestViewerTokenInjection(t *testing.T) {
	store := openTestStore(t)
	relay := NewRelay(store, "10.0.50.10", 3478)
	ctx := context.Background()

	m, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID:              protocol.NewUUID(),
		HardwareUUID:    "hw-viewer",
		Hostname:        "WIN-VIEWER",
		LANIP:           "10.0.0.5",
		CertFingerprint: "fp-viewer",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	sessID := protocol.NewUUID()
	_, err = store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Alice', 'oidc', 'INC-5', 'attended', 'granted', 'active', 'secret-ephemeral-tok', 'hmac', ?, ?)`,
		sessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	)
	if err != nil {
		t.Fatalf("insert session: %v", err)
	}

	var gotQueryToken, gotCookieHeader, gotAuthHeader, gotOrigin, gotReferer, gotXFF, gotFunnel string
	relay.SetStreamOpener(pipeOpener{
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotQueryToken = r.URL.Query().Get("token")
			gotCookieHeader = r.Header.Get("Cookie")
			gotAuthHeader = r.Header.Get("Authorization")
			gotOrigin = r.Header.Get("Origin")
			gotReferer = r.Header.Get("Referer")
			gotXFF = r.Header.Get("X-Forwarded-For")
			gotFunnel = r.Header.Get("Tailscale-Funnel-Request")
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Add("Set-Cookie", "tr_direct=secret-ephemeral-tok; Path=/; HttpOnly")
			_, _ = io.WriteString(w, "viewer-ok")
		}),
	})

	req := httptest.NewRequest(http.MethodGet, "/viewer/"+sessID+"/index.html?token=forged", nil)
	req.Host = "localhost:5173"
	req.Header.Set("Origin", "http://localhost:5173")
	req.Header.Set("Referer", "http://localhost:5173/viewer/"+sessID+"/")
	req.Header.Set("X-Forwarded-For", "10.0.0.99")
	req.Header.Set("Tailscale-Funnel-Request", "1")
	req.AddCookie(&http.Cookie{Name: "tr_direct", Value: "forged-cookie"})
	rec := httptest.NewRecorder()
	relay.ServeViewer(rec, req, &Identity{Subject: "tech1", Role: RoleTechnician})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotQueryToken != "" {
		t.Fatalf("expected ?token= stripped upstream to avoid TailRemote redirect loop, got %q", gotQueryToken)
	}
	if gotCookieHeader != "tr_direct=secret-ephemeral-tok" {
		t.Fatalf("expected upstream Cookie tr_direct=secret-ephemeral-tok, got %q", gotCookieHeader)
	}
	if gotAuthHeader != "Bearer secret-ephemeral-tok" {
		t.Fatalf("expected Authorization Bearer header, got %q", gotAuthHeader)
	}
	if gotOrigin != "http://127.0.0.1:7444" {
		t.Fatalf("expected normalized Origin http://127.0.0.1:7444, got %q", gotOrigin)
	}
	if gotReferer != "http://127.0.0.1:7444/index.html" {
		t.Fatalf("expected normalized Referer http://127.0.0.1:7444/index.html, got %q", gotReferer)
	}
	if gotXFF != "" || gotFunnel != "" {
		t.Fatalf("expected forwarded/funnel headers stripped, got XFF=%q Funnel=%q", gotXFF, gotFunnel)
	}
	for _, sc := range rec.Header().Values("Set-Cookie") {
		if strings.Contains(strings.ToLower(sc), "tr_direct") {
			t.Fatalf("expected upstream tr_direct Set-Cookie stripped from browser response, got %q", sc)
		}
	}

	dlReq := httptest.NewRequest(http.MethodGet, "/viewer/"+sessID+"/api/files/download?token=dl-123", nil)
	dlRec := httptest.NewRecorder()
	relay.ServeViewer(dlRec, dlReq, &Identity{Subject: "tech1", Role: RoleTechnician})
	if dlRec.Code != http.StatusForbidden || !strings.Contains(dlRec.Body.String(), "ERR_TAILREMOTE_FILE_TRANSFER_DISABLED") {
		t.Fatalf("expected /api/files/download to be blocked by policy; status=%d body=%s", dlRec.Code, dlRec.Body.String())
	}
}

func TestViewerHTMLManifestAndHeaderRewriting(t *testing.T) {
	store := openTestStore(t)
	relay := NewRelay(store, "10.0.50.10", 3478)
	ctx := context.Background()

	m, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID:              protocol.NewUUID(),
		HardwareUUID:    "hw-viewer-rw",
		Hostname:        "WIN-VIEWER-RW",
		LANIP:           "10.0.0.6",
		CertFingerprint: "fp-viewer-rw",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	sessID := protocol.NewUUID()
	_, err = store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Alice', 'oidc', 'INC-6', 'attended', 'granted', 'active', 'tok-rw', 'hmac', ?, ?)`,
		sessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	)
	if err != nil {
		t.Fatalf("insert session: %v", err)
	}

	var gotAcceptEnc, gotConn, gotCookie string
	relay.SetStreamOpener(pipeOpener{
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAcceptEnc = r.Header.Get("Accept-Encoding")
			gotConn = r.Header.Get("Connection")
			gotCookie = r.Header.Get("Cookie")

			switch r.URL.Path {
			case "/":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Location", "/login")
				w.Header().Add("Set-Cookie", "tr_sid=abc; Path=/; HttpOnly; Domain=localhost")
				_, _ = io.WriteString(w, `<!doctype html><html><head><link rel="manifest" href="/viewer.webmanifest" /><link rel="stylesheet" href="/style.css" /><script type="module" src="/app.js"></script><script>fetch('/api/status')</script></head><body><img src="/icon.svg" /></body></html>`)
			case "/viewer.webmanifest":
				w.Header().Set("Content-Type", "application/manifest+json")
				_, _ = io.WriteString(w, `{"id":"/","start_url":"/","scope":"/","icons":[{"src":"/icon.svg","type":"image/svg+xml"}]}`)
			default:
				http.NotFound(w, r)
			}
		}),
	})

	tech := &Identity{Subject: "tech1", Role: RoleTechnician}
	base := "/viewer/" + sessID

	// 1. Bare /viewer/<id> redirects 307 to /viewer/<id>/ (preserving non-token query).
	redirReq := httptest.NewRequest(http.MethodGet, base+"?token=bad&foo=bar", nil)
	redirRec := httptest.NewRecorder()
	relay.ServeViewer(redirRec, redirReq, tech)
	if redirRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 redirect, got %d", redirRec.Code)
	}
	if loc := redirRec.Header().Get("Location"); loc != base+"/?foo=bar" {
		t.Fatalf("expected redirect to %q, got %q", base+"/?foo=bar", loc)
	}

	// 2. HTML root request rewrites links, injects bootstrap before inline script, strips tier2_session, scopes Set-Cookie & Location.
	htmlReq := httptest.NewRequest(http.MethodGet, base+"/", nil)
	htmlReq.Header.Set("Accept-Encoding", "gzip, br")
	htmlReq.AddCookie(&http.Cookie{Name: "tier2_session", Value: "console-secret"})
	htmlReq.AddCookie(&http.Cookie{Name: "tr_sid", Value: "abc"})
	htmlRec := httptest.NewRecorder()
	relay.ServeViewer(htmlRec, htmlReq, tech)

	if htmlRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for viewer HTML, got %d: %s", htmlRec.Code, htmlRec.Body.String())
	}
	if gotAcceptEnc != "identity" {
		t.Fatalf("expected Accept-Encoding=identity upstream, got %q", gotAcceptEnc)
	}
	if !strings.EqualFold(gotConn, "close") {
		t.Fatalf("expected Connection=close upstream, got %q", gotConn)
	}
	if strings.Contains(gotCookie, "tier2_session") || !strings.Contains(gotCookie, "tr_sid=abc") {
		t.Fatalf("expected tier2_session stripped and tr_sid forwarded, got Cookie=%q", gotCookie)
	}
	if loc := htmlRec.Header().Get("Location"); loc != base+"/login" {
		t.Fatalf("expected rewritten Location %q, got %q", base+"/login", loc)
	}
	setCookie := htmlRec.Header().Get("Set-Cookie")
	if !strings.Contains(setCookie, "Path="+base+"/") || strings.Contains(strings.ToLower(setCookie), "domain=") {
		t.Fatalf("expected scoped Set-Cookie without Domain, got %q", setCookie)
	}

	body := htmlRec.Body.String()
	for _, want := range []string{
		`href="` + base + `/viewer.webmanifest"`,
		`href="` + base + `/style.css"`,
		`src="` + base + `/app.js"`,
		`src="` + base + `/icon.svg"`,
		`var b="` + base + `"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("rewritten HTML missing %q:\n%s", want, body)
		}
	}
	if strings.Index(body, `var b="`+base+`"`) > strings.Index(body, `fetch('/api/status')`) {
		t.Fatalf("expected injected bootstrap script before inline fetch('/api/status') script:\n%s", body)
	}

	// 3. Manifest JSON fields are rewritten cleanly and remain valid JSON.
	manReq := httptest.NewRequest(http.MethodGet, base+"/viewer.webmanifest", nil)
	manRec := httptest.NewRecorder()
	relay.ServeViewer(manRec, manReq, tech)
	if manRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for manifest, got %d", manRec.Code)
	}
	var man map[string]any
	if err := json.Unmarshal(manRec.Body.Bytes(), &man); err != nil {
		t.Fatalf("invalid rewritten manifest JSON: %v\n%s", err, manRec.Body.String())
	}
	if man["start_url"] != base+"/" || man["scope"] != base+"/" || man["id"] != base+"/" {
		t.Fatalf("unexpected manifest paths: %+v", man)
	}
	icons := man["icons"].([]any)
	if icons[0].(map[string]any)["src"] != base+"/icon.svg" {
		t.Fatalf("unexpected manifest icon src: %+v", icons[0])
	}
}

type sentCommand struct {
	machineID string
	msgType   string
	payload   any
}

type pipeCommandOpener struct {
	pipeOpener
	commands []sentCommand
}

func (p *pipeCommandOpener) SendCommand(machineID, msgType, _ string, payload any) error {
	p.commands = append(p.commands, sentCommand{
		machineID: machineID,
		msgType:   msgType,
		payload:   payload,
	})
	return nil
}

func TestRewriteSDPBodyExtractsTargetAndDeduplicates(t *testing.T) {
	rawSDP := "v=0\r\n" +
		"o=- 456 2 IN IP4 127.0.0.1\r\n" +
		"m=application 58210 UDP/DTLS/SCTP webrtc-datachannel\r\n" +
		"c=IN IP4 169.254.1.220\r\n" +
		"a=ice-ufrag:tail999\r\n" +
		"a=candidate:1 1 udp 2122260223 169.254.1.220 58210 typ host generation 0\r\n" +
		"a=candidate:2 1 udp 2122194687 127.0.0.1 58210 typ host generation 0\r\n" +
		"a=candidate:3 1 udp 2122129151 ::1 58210 typ host generation 0\r\n" +
		"a=candidate:4 1 tcp 1518280447 169.254.1.220 9 typ host tcptype active\r\n"

	body, _ := json.Marshal(map[string]any{
		"sessionID": "tr-sess-1",
		"sdp":       rawSDP,
	})
	res := RewriteSDPBodyEx(body, "application/json", "10.27.82.93", 3478)
	if !res.Changed {
		t.Fatal("expected JSON SDP rewritten")
	}
	if res.Ufrag != "tail999" || res.TargetIP != "127.0.0.1" || res.TargetPort != 58210 {
		t.Fatalf("unexpected extracted metadata: ufrag=%q target=%s:%d", res.Ufrag, res.TargetIP, res.TargetPort)
	}

	var decoded map[string]any
	if err := json.Unmarshal(res.Body, &decoded); err != nil {
		t.Fatalf("invalid JSON after rewrite: %v", err)
	}
	rewrittenSDP := decoded["sdp"].(string)
	if strings.Contains(rewrittenSDP, "::1") || strings.Contains(rewrittenSDP, " tcp ") || strings.Contains(rewrittenSDP, "169.254.1.220") {
		t.Fatalf("expected IPv6, TCP, and original LAN IPs stripped/rewritten:\n%s", rewrittenSDP)
	}
	if cnt := strings.Count(rewrittenSDP, "a=candidate:"); cnt != 1 {
		t.Fatalf("expected exactly 1 deduplicated UDP candidate, got %d:\n%s", cnt, rewrittenSDP)
	}
	if !strings.Contains(rewrittenSDP, "10.27.82.93 3478 typ host") {
		t.Fatalf("expected rewritten public UDP candidate:\n%s", rewrittenSDP)
	}

	// Verify ServeViewer emits UPDATE_RELAY_TARGET via RelayCommandSender on /api/offer.
	store := openTestStore(t)
	relay := NewRelay(store, "10.27.82.93", 3478)
	ctx := context.Background()
	m, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID:              protocol.NewUUID(),
		HardwareUUID:    "hw-offer",
		Hostname:        "WIN-OFFER",
		LANIP:           "169.254.1.220",
		CertFingerprint: "fp-offer",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	sessID := protocol.NewUUID()
	_, err = store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Alice', 'oidc', 'INC-7', 'attended', 'granted', 'active', 'tok-offer', 'hmac', ?, ?)`,
		sessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	)
	if err != nil {
		t.Fatalf("insert session: %v", err)
	}

	opener := &pipeCommandOpener{
		pipeOpener: pipeOpener{
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
			}),
		},
	}
	relay.SetStreamOpener(opener)

	offerReq := httptest.NewRequest(http.MethodPost, "/viewer/"+sessID+"/api/offer", strings.NewReader(`{"sdp":"v=0"}`))
	offerRec := httptest.NewRecorder()
	relay.ServeViewer(offerRec, offerReq, &Identity{Subject: "tech1", Role: RoleTechnician})
	if offerRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /api/offer, got %d: %s", offerRec.Code, offerRec.Body.String())
	}
	if len(opener.commands) != 1 || opener.commands[0].msgType != protocol.MsgUpdateRelayTarget {
		t.Fatalf("expected single %s command, got %+v", protocol.MsgUpdateRelayTarget, opener.commands)
	}
	cmd, ok := opener.commands[0].payload.(protocol.UpdateRelayTargetCommand)
	if !ok || cmd.SessionID != sessID || cmd.TailRTCIP != "127.0.0.1" || cmd.TailRTCPort != 58210 {
		t.Fatalf("unexpected UpdateRelayTargetCommand: %+v", opener.commands[0].payload)
	}
}

func TestRelayDisablesTailRemoteFileTransfer(t *testing.T) {
	store := openTestStore(t)
	relay := NewRelay(store, "10.0.50.10", 3478)
	ctx := context.Background()

	m, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID:              protocol.NewUUID(),
		HardwareUUID:    "hw-blk-ft",
		Hostname:        "WIN-BLKFT",
		LANIP:           "10.0.0.9",
		CertFingerprint: "fp-blk-ft",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	sessID := protocol.NewUUID()
	_, _ = store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Alice', 'oidc', 'INC-8', 'attended', 'granted', 'active', 'tok', 'hmac', ?, ?)`,
		sessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/viewer/" + sessID + "/api/files/upload"},
		{http.MethodGet, "/viewer/" + sessID + "/api/files/download?token=abc"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		relay.ServeViewer(rec, req, &Identity{Subject: "tech1", Role: RoleTechnician})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s expected 403 Forbidden, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "ERR_TAILREMOTE_FILE_TRANSFER_DISABLED") {
			t.Fatalf("expected ERR_TAILREMOTE_FILE_TRANSFER_DISABLED, got %s", rec.Body.String())
		}
	}

	logs, err := store.ListAuditLogs(ctx, 20, false, "")
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	blocked := 0
	for _, l := range logs {
		if l.Action == "TAILREMOTE_FILE_TRANSFER_BLOCKED" {
			blocked++
		}
	}
	if blocked < 2 {
		t.Fatalf("expected 2 TAILREMOTE_FILE_TRANSFER_BLOCKED audit rows, got %d", blocked)
	}

	rewritten := string(rewriteViewerHTML([]byte(`<html><head></head><body><div id="dropDock"></div></body></html>`), "/viewer/"+sessID))
	if !strings.Contains(rewritten, "#dropDock,#dropCursorBadge,#transferStack,#transferQueue,#transferToast{display:none!important") {
		t.Fatalf("expected rewriteViewerHTML to suppress TailRemote drop dock & transfer queue:\n%s", rewritten)
	}
	if !strings.Contains(rewritten, "#t2PamBar{") || !strings.Contains(rewritten, "of('/api/sessions/'+encodeURIComponent(sid)+'/uac/type'") {
		t.Fatalf("expected rewriteViewerHTML to inject #t2PamBar toolbar calling /api/sessions/{id}/uac/type via original fetch:\n%s", rewritten)
	}
}

func TestViewerOriginAndSecFetchSiteEnforcement(t *testing.T) {
	store := openTestStore(t)
	relay := NewRelay(store, "10.0.50.10", 3478)
	ctx := context.Background()

	m, err := store.UpsertEnrolledMachine(ctx, Machine{
		ID:              protocol.NewUUID(),
		HardwareUUID:    "hw-viewer-origin",
		Hostname:        "WIN-ORIGIN",
		LANIP:           "10.0.0.10",
		CertFingerprint: "fp-viewer-origin",
	})
	if err != nil {
		t.Fatalf("UpsertEnrolledMachine: %v", err)
	}
	sessID := protocol.NewUUID()
	_, err = store.db.ExecContext(ctx, `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, session_mode, consent_status, status, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Alice', 'oidc', 'INC-9', 'attended', 'granted', 'active', 'tok-origin', 'hmac', ?, ?)`,
		sessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	)
	if err != nil {
		t.Fatalf("insert session: %v", err)
	}

	relay.SetStreamOpener(pipeOpener{
		handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "ok")
		}),
	})

	tech := &Identity{Subject: "tech1", Role: RoleTechnician}
	cases := []struct {
		name         string
		origin       string
		secFetchSite string
		wantCode     int
		wantErrCode  string
	}{
		{name: "evil origin on GET", origin: "https://evil.example", wantCode: http.StatusForbidden, wantErrCode: "ERR_INVALID_ORIGIN"},
		{name: "cross-site fetch site on GET", secFetchSite: "cross-site", wantCode: http.StatusForbidden, wantErrCode: "ERR_CROSS_SITE_VIEWER"},
		{name: "same-site fetch site on GET", secFetchSite: "same-site", wantCode: http.StatusForbidden, wantErrCode: "ERR_CROSS_SITE_VIEWER"},
		{name: "same-origin with matching origin", origin: "https://console.local", secFetchSite: "same-origin", wantCode: http.StatusOK},
		{name: "direct navigation none", secFetchSite: "none", wantCode: http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/viewer/"+sessID+"/", nil)
			req.Host = "console.local"
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			rec := httptest.NewRecorder()
			relay.ServeViewer(rec, req, tech)
			if rec.Code != tc.wantCode {
				t.Fatalf("expected %d, got %d: %s", tc.wantCode, rec.Code, rec.Body.String())
			}
			if tc.wantErrCode != "" && !strings.Contains(rec.Body.String(), tc.wantErrCode) {
				t.Fatalf("expected error code %s, got %s", tc.wantErrCode, rec.Body.String())
			}
		})
	}
}

func TestViewerCSPHostIsolationAndAdminOnlyUpdate(t *testing.T) {
	csp := buildViewerCSP(httptest.NewRequest(http.MethodGet, "https://viewer.tier2.local/viewer/test/", nil), "/viewer/test", true)
	if !strings.Contains(csp, "form-action 'none'") {
		t.Fatalf("expected viewer CSP to contain form-action 'none', got %q", csp)
	}

	srv, store, hub := newTestServer(t)
	srv.relay.ConfigureViewerHost("viewer.tier2.local", []byte("0123456789abcdef0123456789abcdef"))
	handler := srv.Handler()
	m := seedOnlineApprovedMachine(t, store, hub, "VIEWER-ISO")
	techCookie := issueCookieForTest(t, srv, "tech1", RoleTechnician)
	adminCookie := issueCookieForTest(t, srv, "adm1", RoleAdmin)

	// Seed active session for tech1.
	sessID := protocol.NewUUID()
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO sessions (id, machine_id, technician_id, technician_name, auth_provider, ticket_ref, reason, session_mode, consent_status, status, viewer_connected, ephemeral_token, relay_hmac_key, started_at, expires_at)
		VALUES (?, ?, 'tech1', 'Tech 1', 'oidc', 'INC-ISO', 'Viewer isolation test', 'attended', 'granted', 'active', 1, 'tok', 'hmac', ?, ?)`,
		sessID, m.ID, time.Now().UTC(), time.Now().UTC().Add(30*time.Minute),
	); err != nil {
		t.Fatalf("seed session: %v", err)
	}

	// 1. Main console host redirects /viewer/{id}/ to viewer_public_host with single-use ?t2v=.
	mainReq := httptest.NewRequest(http.MethodGet, "https://console.tier2.local/viewer/"+sessID+"/", nil)
	mainReq.Host = "console.tier2.local"
	mainReq.AddCookie(techCookie)
	mainRec := httptest.NewRecorder()
	handler.ServeHTTP(mainRec, mainReq)
	if mainRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect from main host to viewer host, got %d: %s", mainRec.Code, mainRec.Body.String())
	}
	loc := mainRec.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://viewer.tier2.local/viewer/"+sessID+"/?t2v=") {
		t.Fatalf("unexpected viewer redirect Location: %q", loc)
	}

	// 2. Exchanging ?t2v= on viewer_public_host sets scoped tier2_viewer cookie and redirects cleanly.
	idx := strings.Index(loc, "?t2v=")
	t2vPath := "https://viewer.tier2.local/viewer/" + sessID + "/" + loc[idx:]
	exReq := httptest.NewRequest(http.MethodGet, t2vPath, nil)
	exReq.Host = "viewer.tier2.local"
	exRec := httptest.NewRecorder()
	handler.ServeHTTP(exRec, exReq)
	if exRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 after t2v exchange, got %d: %s", exRec.Code, exRec.Body.String())
	}
	var viewerCookie *http.Cookie
	for _, c := range exRec.Result().Cookies() {
		if c.Name == viewerCookieName {
			viewerCookie = c
		}
	}
	if viewerCookie == nil || viewerCookie.Path != "/viewer/"+sessID+"/" {
		t.Fatalf("expected scoped %s cookie at /viewer/%s/, got %+v", viewerCookieName, sessID, viewerCookie)
	}

	// 3. Reusing the single-use t2v token must be rejected.
	replayReq := httptest.NewRequest(http.MethodGet, t2vPath, nil)
	replayReq.Host = "viewer.tier2.local"
	replayRec := httptest.NewRecorder()
	handler.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed t2v token, got %d: %s", replayRec.Code, replayRec.Body.String())
	}

	// 4. Non-/viewer/ API requests on viewer_public_host are blocked with 403 ERR_VIEWER_HOST_ONLY.
	apiReq := httptest.NewRequest(http.MethodGet, "https://viewer.tier2.local/api/machines", nil)
	apiReq.Host = "viewer.tier2.local"
	apiReq.AddCookie(adminCookie)
	apiRec := httptest.NewRecorder()
	handler.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusForbidden || !strings.Contains(apiRec.Body.String(), "ERR_VIEWER_HOST_ONLY") {
		t.Fatalf("expected 403 ERR_VIEWER_HOST_ONLY on viewer host API path, got %d: %s", apiRec.Code, apiRec.Body.String())
	}

	// 5. POST /api/machines/{id}/update rejects technician with 403.
	updTech := doJSONReq(t, handler, http.MethodPost, "/api/machines/"+m.ID+"/update", techCookie, map[string]string{
		"release_id": protocol.NewUUID(),
	})
	if updTech.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for technician calling /update, got %d: %s", updTech.Code, updTech.Body.String())
	}
}
