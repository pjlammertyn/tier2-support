package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unicode/utf16"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

func decodeTestT2CPResponse(t *testing.T, raw []byte) (status uint16, ttl uint32, dom, usr, pwd string) {
	t.Helper()
	if len(raw) < 12 {
		t.Fatalf("short T2CP response: %d bytes", len(raw))
	}
	if string(raw[0:4]) != "T2CP" {
		t.Fatalf("unexpected T2CP magic: %q", string(raw[0:4]))
	}
	if ver := binary.LittleEndian.Uint16(raw[4:6]); ver != 1 {
		t.Fatalf("unexpected T2CP version: %d", ver)
	}
	status = binary.LittleEndian.Uint16(raw[6:8])
	ttl = binary.LittleEndian.Uint32(raw[8:12])

	readStr := func(off int) (string, int) {
		n := int(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
		u := make([]uint16, n)
		for i := 0; i < n; i++ {
			u[i] = binary.LittleEndian.Uint16(raw[off : off+2])
			off += 2
		}
		return string(utf16.Decode(u)), off
	}
	off := 12
	dom, off = readStr(off)
	usr, off = readStr(off)
	pwd, _ = readStr(off)
	return status, ttl, dom, usr, pwd
}

func makeTestT2CPRequest(op uint16, sessID uint32) []byte {
	var req [12]byte
	copy(req[0:4], "T2CP")
	binary.LittleEndian.PutUint16(req[4:6], 1)
	binary.LittleEndian.PutUint16(req[6:8], op)
	binary.LittleEndian.PutUint32(req[8:12], sessID)
	return req[:]
}

type bufReadWriter struct {
	in  *bytes.Reader
	out bytes.Buffer
}

func (b *bufReadWriter) Read(p []byte) (int, error)  { return b.in.Read(p) }
func (b *bufReadWriter) Write(p []byte) (int, error) { return b.out.Write(p) }

func TestUACBrokerProtocolStagePollConsumeAndScrub(t *testing.T) {
	broker := NewUACBroker()
	defer broker.Cancel()

	// 1. Poll when empty returns NONE.
	rw := &bufReadWriter{in: bytes.NewReader(makeTestT2CPRequest(T2CPOpPollStatus, 1))}
	broker.HandleT2CPConnection(rw, true)
	st, _, dom, usr, pwd := decodeTestT2CPResponse(t, rw.out.Bytes())
	if st != T2CPStatusNone || dom != "" || usr != "" || pwd != "" {
		t.Fatalf("expected NONE empty response, got status=%d dom=%q usr=%q pwd=%q", st, dom, usr, pwd)
	}

	// 2. Stage credential (scrubs source PAMCredentials.Password).
	creds := &protocol.PAMCredentials{
		Domain:   "CORP",
		Username: "t2-alice",
		Password: "OneTimeUACSecret!77",
	}
	stagedStatus, err := broker.Stage(creds, 30*time.Second, "alice", "INC-500")
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if creds.Password != "" {
		t.Fatal("expected Stage to clear creds.Password")
	}
	if !stagedStatus.Staged || stagedStatus.Account != `CORP\t2-alice` || stagedStatus.TTLRemainingSeconds <= 0 {
		t.Fatalf("unexpected staged status: %+v", stagedStatus)
	}

	// 3. Untrusted caller gets DENIED without consuming the staged credential.
	untrustedRW := &bufReadWriter{in: bytes.NewReader(makeTestT2CPRequest(T2CPOpConsumeCred, 1))}
	broker.HandleT2CPConnection(untrustedRW, false)
	st, _, _, _, pwd = decodeTestT2CPResponse(t, untrustedRW.out.Bytes())
	if st != T2CPStatusDenied || pwd != "" {
		t.Fatalf("expected DENIED with empty pwd, got status=%d pwd=%q", st, pwd)
	}

	// 4. Poll returns READY + domain/username + EMPTY password (never leaked on poll).
	pollRW := &bufReadWriter{in: bytes.NewReader(makeTestT2CPRequest(T2CPOpPollStatus, 1))}
	broker.HandleT2CPConnection(pollRW, true)
	st, ttl, dom, usr, pwd := decodeTestT2CPResponse(t, pollRW.out.Bytes())
	if st != T2CPStatusReady || ttl == 0 || dom != "CORP" || usr != "t2-alice" || pwd != "" {
		t.Fatalf("unexpected poll response: status=%d ttl=%d dom=%q usr=%q pwd=%q", st, ttl, dom, usr, pwd)
	}

	// 5. Consume returns UTF-16LE password once and scrubs broker state.
	consumeRW := &bufReadWriter{in: bytes.NewReader(makeTestT2CPRequest(T2CPOpConsumeCred, 1))}
	broker.HandleT2CPConnection(consumeRW, true)
	st, _, dom, usr, pwd = decodeTestT2CPResponse(t, consumeRW.out.Bytes())
	if st != T2CPStatusReady || dom != "CORP" || usr != "t2-alice" || pwd != "OneTimeUACSecret!77" {
		t.Fatalf("unexpected consume response: status=%d dom=%q usr=%q pwd=%q", st, dom, usr, pwd)
	}

	// 6. Second consume returns NONE (strictly single-use).
	consume2RW := &bufReadWriter{in: bytes.NewReader(makeTestT2CPRequest(T2CPOpConsumeCred, 1))}
	broker.HandleT2CPConnection(consume2RW, true)
	st, _, _, _, pwd = decodeTestT2CPResponse(t, consume2RW.out.Bytes())
	if st != T2CPStatusNone || pwd != "" {
		t.Fatalf("expected NONE after single-use consume, got status=%d pwd=%q", st, pwd)
	}
}

func TestIsAllowedUACForegroundPathAndFormatAccount(t *testing.T) {
	if got := formatUACAccount("AZO", "pieterjan"); got != `AZO\pieterjan` {
		t.Fatalf("formatUACAccount mismatch: %q", got)
	}
	if got := formatUACAccount("AZO", `AZO\pieterjan`); got != `AZO\pieterjan` {
		t.Fatalf("formatUACAccount already qualified mismatch: %q", got)
	}
	if got := formatUACAccount("AZO", "pieterjan@azo.local"); got != "pieterjan@azo.local" {
		t.Fatalf("formatUACAccount UPN mismatch: %q", got)
	}

	cases := []struct {
		exe          string
		sysRoot      string
		desktop      string
		allowLogonUI bool
		logonUIOnly  bool
		want         bool
	}{
		{`C:\Windows\System32\consent.exe`, `C:\Windows`, `Winlogon`, false, false, true},
		{`c:\windows\system32\consent.exe`, `C:\Windows`, `Default`, false, false, false},
		{`D:\WINNT\System32\consent.exe`, `D:\WINNT`, `Winlogon`, false, false, true},
		{`C:\Windows\System32\CredentialUIBroker.exe`, `C:\Windows`, `Winlogon`, false, false, true},
		{`C:\Windows\System32\CredentialUIBroker.exe`, `C:\Windows`, `Default`, false, false, false},
		{`C:\Windows\System32\logonui.exe`, `C:\Windows`, `Winlogon`, false, false, false},
		{`C:\Windows\System32\logonui.exe`, `C:\Windows`, `Winlogon`, true, false, true},
		{`C:\Windows\System32\consent.exe`, `C:\Windows`, `Winlogon`, true, true, false},
		{`C:\Windows\System32\logonui.exe`, `C:\Windows`, `Winlogon`, true, true, true},
		{`C:\Windows\System32\logonui.exe`, `C:\Windows`, `Default`, true, true, false},
		{`C:\Windows\System32\notepad.exe`, `C:\Windows`, `Default`, false, false, false},
		{`C:\Temp\consent.exe`, `C:\Windows`, `Default`, false, false, false},
		{`C:\Windows\System32\consent.exe.bak`, `C:\Windows`, `Winlogon`, false, false, false},
	}
	for _, tc := range cases {
		if got := isAllowedUACForegroundPath(tc.exe, tc.sysRoot, tc.desktop, tc.allowLogonUI, tc.logonUIOnly); got != tc.want {
			t.Errorf("isAllowedUACForegroundPath(%q, %q, %q, %v, %v) = %v, want %v", tc.exe, tc.sysRoot, tc.desktop, tc.allowLogonUI, tc.logonUIOnly, got, tc.want)
		}
	}
}

func TestHandleUACStreamSendSAS(t *testing.T) {
	ag := NewAgent(&config.AgentConfig{}, "", "dev", &mockPlatform{})
	ag.activeSession = &activeSessionState{id: "sess-1", mode: protocol.SessionModeAttended}
	var sasCalls int
	ag.uacSASHook = func() (string, error) {
		sasCalls++
		return "", nil
	}

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ag.handleUACStream(context.Background(), c2)
	}()
	env, err := protocol.NewEnvelope("UAC_REQ", "", protocol.UACInjectionRequest{
		Op:        protocol.UACOpSendSAS,
		Actor:     "tech1",
		TicketRef: "INC-901",
	})
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	if err := protocol.WriteFrame(c1, env); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	respEnv, err := protocol.ReadFrame(c1)
	_ = c1.Close()
	<-done
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	var resp protocol.UACInjectionResponse
	if err := respEnv.DecodePayload(&resp); err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if !resp.OK || sasCalls != 1 {
		t.Fatalf("expected OK SAS dispatch with 1 hook call, got resp=%+v sasCalls=%d", resp, sasCalls)
	}
}

func TestHandleUACStreamTypeDispatchAndScrubbing(t *testing.T) {
	ag := NewAgent(&config.AgentConfig{}, "", "dev", &mockPlatform{})
	ag.activeSession = &activeSessionState{id: "sess-1", mode: protocol.SessionModeAttended}
	var gotMode, gotDomain, gotUser, gotPass string
	var hookCreds *protocol.PAMCredentials
	var returnCode string
	var returnErr error

	ag.uacTypeHook = func(creds *protocol.PAMCredentials, mode string) (string, error) {
		gotMode = mode
		gotDomain = creds.Domain
		gotUser = creds.Username
		gotPass = creds.Password
		hookCreds = creds
		return returnCode, returnErr
	}

	callType := func(req protocol.UACInjectionRequest) protocol.UACInjectionResponse {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			ag.handleUACStream(context.Background(), c2)
		}()
		env, err := protocol.NewEnvelope("UAC_REQ", "", req)
		if err != nil {
			t.Fatalf("NewEnvelope: %v", err)
		}
		if err := protocol.WriteFrame(c1, env); err != nil {
			t.Fatalf("WriteFrame: %v", err)
		}
		respEnv, err := protocol.ReadFrame(c1)
		_ = c1.Close()
		<-done
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		var resp protocol.UACInjectionResponse
		if err := respEnv.DecodePayload(&resp); err != nil {
			t.Fatalf("DecodePayload: %v", err)
		}
		return resp
	}

	creds := &protocol.PAMCredentials{
		Domain:   "AZO",
		Username: "t2-admin",
		Password: "SecretTypeValue!99",
	}
	resp := callType(protocol.UACInjectionRequest{
		Op:          protocol.UACOpType,
		TypeMode:    protocol.UACTypeModeUserAndPassword,
		Actor:       "adm1",
		TicketRef:   "INC-900",
		Credentials: creds,
	})
	if !resp.OK {
		t.Fatalf("expected OK response, got %+v", resp)
	}
	if gotMode != protocol.UACTypeModeUserAndPassword || gotDomain != "AZO" || gotUser != "t2-admin" || gotPass != "SecretTypeValue!99" {
		t.Fatalf("unexpected hook args: mode=%q dom=%q usr=%q", gotMode, gotDomain, gotUser)
	}
	if hookCreds == nil || hookCreds.Password != "" {
		t.Fatal("expected agent req.Credentials.Password to be scrubbed")
	}

	returnCode = protocol.ErrCodeUACNotActive
	returnErr = context.DeadlineExceeded
	respErr := callType(protocol.UACInjectionRequest{
		Op: protocol.UACOpType,
		Credentials: &protocol.PAMCredentials{
			Domain:   "AZO",
			Username: "t2-admin",
			Password: "SecretTypeValue!99",
		},
	})
	if respErr.OK || respErr.Code != protocol.ErrCodeUACNotActive {
		t.Fatalf("expected ERR_UAC_NOT_ACTIVE propagation, got %+v", respErr)
	}
}
