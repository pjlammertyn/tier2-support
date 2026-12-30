package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tier2-support/internal/branding"
	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

type fakeBanner struct {
	closed       atomic.Bool
	connected    atomic.Bool
	disconnectCh chan struct{}
	once         sync.Once
}

func (f *fakeBanner) Close() error {
	f.closed.Store(true)
	return nil
}

func (f *fakeBanner) SetConnected(v bool) {
	f.connected.Store(v)
}

func (f *fakeBanner) DisconnectRequested() <-chan struct{} {
	return f.disconnectCh
}

func (f *fakeBanner) triggerDisconnect() {
	if f.disconnectCh != nil {
		f.once.Do(func() { close(f.disconnectCh) })
	}
}

type mockPlatform struct {
	mu                     sync.Mutex
	trRunning              bool
	rogueListener          bool
	rogueDetail            string
	lastCheckSessionActive bool
	lastCheckBinPath       string
	consoleUser            string
	consoleState           string
	integrityErr           error
	consentGranted         bool
	unattendedDecision     UnattendedUIDecision
	unattendedHook         func()
	killedCount            int
	disconnectNotices      int
	banner                 *fakeBanner
	lastUIOpts             UIOptions
}

func (m *mockPlatform) SetUIOptions(opts UIOptions) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastUIOpts = opts
}

func (m *mockPlatform) VerifyTailRemote(_, _, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.integrityErr
}
func (m *mockPlatform) IsTailRemoteRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.trRunning
}
func (m *mockPlatform) KillTailRemoteProcesses() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.killedCount++
	m.trRunning = false
	return nil
}
func (m *mockPlatform) CheckRogueListeners(_ int, sessionActive bool, tailRemoteBinPath string) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastCheckSessionActive = sessionActive
	m.lastCheckBinPath = tailRemoteBinPath
	return m.rogueListener, m.rogueDetail, nil
}
func (m *mockPlatform) EnsureTailRemoteFirewallBlock(string) error { return nil }
func (m *mockPlatform) DisableTailRemoteStartup() error            { return nil }
func (m *mockPlatform) GetActiveConsoleUser() (string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.consoleState == "" && m.consoleUser == "" {
		return `CORP\jdoe`, "active"
	}
	return m.consoleUser, m.consoleState
}
func (m *mockPlatform) PromptAttendedConsent(string, string, string, int) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.consentGranted {
		return true, "user_approved", nil
	}
	return false, "user_denied", nil
}
func (m *mockPlatform) PromptUnattendedApproval(string, string, string, time.Time, time.Time, int, int, bool) (UnattendedUIDecision, error) {
	if m.unattendedHook != nil {
		m.unattendedHook()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.unattendedDecision, nil
}
func (m *mockPlatform) ShowBanner(string, string, bool) (BannerHandle, error) {
	b := &fakeBanner{disconnectCh: make(chan struct{})}
	m.mu.Lock()
	m.banner = b
	m.mu.Unlock()
	return b, nil
}
func (m *mockPlatform) ShowDisconnectNotice(string, string, string) error {
	m.mu.Lock()
	m.disconnectNotices++
	m.mu.Unlock()
	return nil
}
func (m *mockPlatform) ApplyUpdate(context.Context, *http.Client, *config.AgentConfig, string, protocol.DeployUpdateCommand) error {
	return nil
}

func readEnvelopeTimeout(t *testing.T, c net.Conn) protocol.Envelope {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	env, err := protocol.ReadFrame(c)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	return env
}

func TestValidateLoopbackOnlyAddress(t *testing.T) {
	if err := ValidateLoopbackOnlyAddress("127.0.0.1:7444"); err != nil {
		t.Fatalf("expected loopback allowed: %v", err)
	}
	if err := ValidateLoopbackOnlyAddress("0.0.0.0:7444"); err == nil {
		t.Fatal("expected 0.0.0.0:7444 rejected")
	}
	if err := ValidateLoopbackOnlyAddress("10.0.0.5:7444"); err == nil {
		t.Fatal("expected LAN IP rejected")
	}
}

func TestAgentLocalAntiSelfApprovalGuards(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:3478"
	cfg.Policy.UnattendedPostSessionCooldownSeconds = 30

	// Listen on local loopback UDP port to simulate TailRTC socket for StartUDPRelay.
	rtcPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = rtcPC.Close() }()
	rtcPort := rtcPC.LocalAddr().(*net.UDPAddr).Port

	plat := &mockPlatform{consentGranted: true}
	ag := NewAgent(cfg, "", "1.0.0", plat)
	ag.SetTailRemoteExecutor(func(_ string, args []string) (string, string, error) {
		switch {
		case args[0] == "direct" && len(args) > 1 && args[1] == "rotate-token":
			return "token=ephemeral-test-token-1234", "", nil
		case args[0] == "start":
			return fmt.Sprintf("tailrtc=%d", rtcPort), "", nil
		default:
			return "", "", nil
		}
	})

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	// 1. Pre-display gate blocks when tailremote.exe is already running.
	plat.mu.Lock()
	plat.trRunning = true
	plat.mu.Unlock()

	reqCmd := protocol.RequestUnattendedApprovalCommand{
		GrantID:        "g-1",
		TechnicianName: "Alice",
		TicketRef:      "INC-1",
		ProposedStart:  time.Now().UTC(),
		ProposedEnd:    time.Now().UTC().Add(time.Hour),
	}
	env1, _ := protocol.NewEnvelope(protocol.MsgRequestUnattendedApproval, "r1", reqCmd)
	go ag.HandleEnvelope(context.Background(), env1)

	ev1 := readEnvelopeTimeout(t, c2)
	if ev1.Type != protocol.MsgUnattendedApprovalResult {
		t.Fatalf("expected UNATTENDED_APPROVAL_RESULT, got %s", ev1.Type)
	}
	var res1 protocol.UnattendedApprovalResultEvent
	_ = ev1.DecodePayload(&res1)
	if res1.Granted || res1.Reason != "active_session_or_cooldown" {
		t.Fatalf("expected pre-display denial, got %+v", res1)
	}

	// 2. Start an attended session -> verify SESSION_READY -> stop -> verify cooldown blocks unattended prompt.
	plat.mu.Lock()
	plat.trRunning = false
	plat.mu.Unlock()

	sessID := protocol.NewUUID()
	startEnv, _ := protocol.NewEnvelope(protocol.MsgStartSession, "r2", protocol.StartSessionCommand{
		SessionID:      sessID,
		SessionMode:    protocol.SessionModeAttended,
		TechnicianID:   "tech1",
		TechnicianName: "Alice",
		TicketRef:      "INC-2",
		RelayHMACKey:   "0123456789abcdef0123456789abcdef",
		ExpiresAt:      time.Now().UTC().Add(10 * time.Minute),
	})
	go ag.HandleEnvelope(context.Background(), startEnv)

	consentEv := readEnvelopeTimeout(t, c2)
	if consentEv.Type != protocol.MsgConsentResult {
		t.Fatalf("expected CONSENT_RESULT, got %s", consentEv.Type)
	}
	readyEv := readEnvelopeTimeout(t, c2)
	if readyEv.Type != protocol.MsgSessionReady {
		t.Fatalf("expected SESSION_READY, got %s", readyEv.Type)
	}

	// Lock/logoff must terminate attended session and close banner.
	go ag.TerminateAttendedOnLockOrLogoff()
	stopEv := readEnvelopeTimeout(t, c2)
	if stopEv.Type != protocol.MsgSessionStopped {
		t.Fatalf("expected SESSION_STOPPED, got %s", stopEv.Type)
	}
	if !plat.banner.closed.Load() {
		t.Fatal("expected active session banner closed on stop")
	}

	// Cooldown is 30s -> unattended request immediately after session stop must be denied!
	envCooldown, _ := protocol.NewEnvelope(protocol.MsgRequestUnattendedApproval, "r3", reqCmd)
	go ag.HandleEnvelope(context.Background(), envCooldown)
	evCool := readEnvelopeTimeout(t, c2)
	var resCool protocol.UnattendedApprovalResultEvent
	_ = evCool.DecodePayload(&resCool)
	if resCool.Granted || resCool.Reason != "active_session_or_cooldown" {
		t.Fatalf("expected cooldown block, got %+v", resCool)
	}

	// 3. Expire cooldown -> while popup is open, START_SESSION is locked out, and user approval succeeds.
	ag.mu.Lock()
	ag.lastSessionEndedAt = time.Now().UTC().Add(-2 * time.Minute)
	ag.mu.Unlock()

	appStart := time.Now().UTC()
	appEnd := appStart.Add(30 * time.Minute)
	plat.mu.Lock()
	plat.unattendedDecision = UnattendedUIDecision{
		Granted:        true,
		ApprovedByUser: `CORP\jdoe`,
		ApprovedStart:  appStart,
		ApprovedEnd:    appEnd,
		UserAdjusted:   true,
		Reason:         "user_approved",
	}
	var startRejectedDuringPopup bool
	plat.unattendedHook = func() {
		// Attempt START_SESSION while popup is open; must be rejected!
		sEnv, _ := protocol.NewEnvelope(protocol.MsgStartSession, "r-lockout", protocol.StartSessionCommand{
			SessionID: protocol.NewUUID(),
		})
		ag.HandleEnvelope(context.Background(), sEnv)
		startRejectedDuringPopup = true
	}
	plat.mu.Unlock()

	envAllow, _ := protocol.NewEnvelope(protocol.MsgRequestUnattendedApproval, "r4", reqCmd)
	go ag.HandleEnvelope(context.Background(), envAllow)

	// Expect SESSION_STOPPED from locked-out START_SESSION and UNATTENDED_APPROVAL_RESULT granted=true.
	gotA := readEnvelopeTimeout(t, c2)
	gotB := readEnvelopeTimeout(t, c2)
	var gotApproval *protocol.UnattendedApprovalResultEvent
	var gotLockout *protocol.SessionStoppedEvent
	for _, ev := range []protocol.Envelope{gotA, gotB} {
		if ev.Type == protocol.MsgUnattendedApprovalResult {
			var r protocol.UnattendedApprovalResultEvent
			_ = ev.DecodePayload(&r)
			gotApproval = &r
		} else if ev.Type == protocol.MsgSessionStopped {
			var r protocol.SessionStoppedEvent
			_ = ev.DecodePayload(&r)
			gotLockout = &r
		}
	}
	if !startRejectedDuringPopup || gotLockout == nil || gotLockout.Reason != "session_or_unattended_prompt_active" {
		t.Fatalf("expected START_SESSION lockout while popup open, got %+v", gotLockout)
	}
	if gotApproval == nil || !gotApproval.Granted || !gotApproval.UserAdjusted {
		t.Fatalf("expected granted user-adjusted unattended approval, got %+v", gotApproval)
	}
}

func TestTailRemoteVersionFromPE(t *testing.T) {
	missing := NewTailRemoteCLI(filepath.Join(t.TempDir(), "missing.exe"))
	if got := missing.Version(); got != "" {
		t.Fatalf("expected empty version for missing exe, got %q", got)
	}

	assetPath := filepath.Join("..", "..", "cmd", "tier2-agent", "assets", "tailremote.exe")
	if _, err := os.Stat(assetPath); err == nil {
		ver := NewTailRemoteCLI(assetPath).Version()
		if ver == "" {
			t.Fatalf("expected non-empty PE version for %s", assetPath)
		}
	}
}

func TestAgentSyncBrandingMergesOverLocalUI(t *testing.T) {
	dir := t.TempDir()
	localLogo := filepath.Join(dir, "local-logo.png")
	if err := os.WriteFile(localLogo, branding.DefaultLogoPNG(), 0o600); err != nil {
		t.Fatalf("write local logo: %v", err)
	}

	cfg := config.DefaultAgentConfig()
	cfg.UI = config.AgentUIConfig{
		Language:         "nl",
		OrganizationName: "Local Org",
		LogoPath:         localLogo,
		Texts: branding.Texts{
			BtnAllow:   "Local Allow",
			BtnDecline: "Local Decline",
		},
	}

	plat := &mockPlatform{}
	ag := NewAgent(cfg, filepath.Join(dir, "agent.toml"), "1.0.0", plat)

	plat.mu.Lock()
	initial := plat.lastUIOpts
	plat.mu.Unlock()
	if initial.OrganizationName != "Local Org" || initial.Language != "nl" || initial.LogoBase64 == "" {
		t.Fatalf("expected local UI options + logo initialized, got org=%q lang=%q logoLen=%d", initial.OrganizationName, initial.Language, len(initial.LogoBase64))
	}

	syncCmd := protocol.SyncBrandingCommand{
		OrganizationName: "Console Org",
		Language:         "fr",
		HasCustomLogo:    true,
		LogoBase64:       base64.StdEncoding.EncodeToString(branding.DefaultLogoPNG()),
		Texts: branding.Texts{
			BtnAllow: "Console Autoriser",
		},
	}
	env, err := protocol.NewEnvelope(protocol.MsgSyncBranding, "b1", syncCmd)
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	ag.HandleEnvelope(context.Background(), env)

	plat.mu.Lock()
	synced := plat.lastUIOpts
	plat.mu.Unlock()
	if synced.OrganizationName != "Console Org" || synced.Language != "fr" {
		t.Fatalf("expected Console Org / fr, got %+v", synced)
	}
	if synced.Texts.BtnAllow != "Console Autoriser" || synced.Texts.BtnDecline != "Local Decline" {
		t.Fatalf("expected Console override BtnAllow + preserved local BtnDecline, got %+v", synced.Texts)
	}
	if synced.LogoBase64 != syncCmd.LogoBase64 {
		t.Fatal("expected synced Console LogoBase64")
	}
}

func TestWatchdogPassesSessionStateAndStopsRogueActiveSession(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	banner := &fakeBanner{}
	plat := &mockPlatform{}
	ag := NewAgent(cfg, "", "1.0.0", plat)
	ag.mu.Lock()
	ag.activeSession = &activeSessionState{id: "sess-1", banner: banner}
	ag.mu.Unlock()

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	go ag.sendHeartbeatAndWatchdog(context.Background())
	hb := readEnvelopeTimeout(t, c2)
	if hb.Type != protocol.MsgHeartbeat {
		t.Fatalf("expected HEARTBEAT, got %s", hb.Type)
	}
	var hbEv protocol.HeartbeatEvent
	_ = hb.DecodePayload(&hbEv)
	if !hbEv.IntegrityOK {
		t.Fatal("expected IntegrityOK=true when no rogue listener reported")
	}
	plat.mu.Lock()
	gotActive := plat.lastCheckSessionActive
	gotPath := plat.lastCheckBinPath
	plat.rogueListener = true
	plat.rogueDetail = "missing firewall block rule"
	plat.mu.Unlock()

	if !gotActive {
		t.Fatal("expected CheckRogueListeners called with sessionActive=true")
	}
	if gotPath != filepath.Clean(cfg.TailRemote.BinPath) {
		t.Fatalf("expected binPath %q, got %q", filepath.Clean(cfg.TailRemote.BinPath), gotPath)
	}

	go ag.sendHeartbeatAndWatchdog(context.Background())
	ev1 := readEnvelopeTimeout(t, c2)
	ev2 := readEnvelopeTimeout(t, c2)
	ev3 := readEnvelopeTimeout(t, c2)

	var stopped *protocol.SessionStoppedEvent
	var violation *protocol.IntegrityViolationEvent
	var hbAfter *protocol.HeartbeatEvent
	for _, ev := range []protocol.Envelope{ev1, ev2, ev3} {
		switch ev.Type {
		case protocol.MsgSessionStopped:
			var p protocol.SessionStoppedEvent
			_ = ev.DecodePayload(&p)
			stopped = &p
		case protocol.MsgIntegrityViolation:
			var p protocol.IntegrityViolationEvent
			_ = ev.DecodePayload(&p)
			violation = &p
		case protocol.MsgHeartbeat:
			var p protocol.HeartbeatEvent
			_ = ev.DecodePayload(&p)
			hbAfter = &p
		}
	}
	if stopped == nil || stopped.SessionID != "sess-1" || stopped.Reason != "rogue_non_loopback_listener" {
		t.Fatalf("expected SESSION_STOPPED for rogue listener, got %+v", stopped)
	}
	if violation == nil || violation.Code != "ROGUE_NON_LOOPBACK_LISTENER" || violation.Details != "missing firewall block rule" {
		t.Fatalf("unexpected INTEGRITY_VIOLATION: %+v", violation)
	}
	if hbAfter == nil || hbAfter.IntegrityOK || hbAfter.ActiveSessionID != "" {
		t.Fatalf("expected post-kill heartbeat IntegrityOK=false ActiveSessionID='', got %+v", hbAfter)
	}
	if !banner.closed.Load() {
		t.Fatal("expected active session banner closed when stopping rogue active session")
	}
}

func TestWatchdogSkipsProcessKillWhileSessionStarting(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	plat := &mockPlatform{trRunning: true}
	ag := NewAgent(cfg, "", "1.0.0", plat)
	ag.mu.Lock()
	ag.sessionStarting = true
	ag.mu.Unlock()

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	go ag.sendHeartbeatAndWatchdog(context.Background())
	hb := readEnvelopeTimeout(t, c2)
	if hb.Type != protocol.MsgHeartbeat {
		t.Fatalf("expected HEARTBEAT, got %s", hb.Type)
	}
	var hbEv protocol.HeartbeatEvent
	_ = hb.DecodePayload(&hbEv)
	if !hbEv.IntegrityOK {
		t.Fatal("expected IntegrityOK=true while session startup is in progress")
	}

	plat.mu.Lock()
	killed := plat.killedCount
	stillRunning := plat.trRunning
	checkedActive := plat.lastCheckSessionActive
	plat.mu.Unlock()

	if killed != 0 || !stillRunning {
		t.Fatalf("expected watchdog not to kill tailremote during startup (killed=%d, trRunning=%v)", killed, stillRunning)
	}
	if !checkedActive {
		t.Fatal("expected CheckRogueListeners called with sessionActive=true during startup")
	}
}

func recordingExecutor(calls *[]string, failDirect bool) SessionExecutor {
	return func(_ string, args []string) (string, string, error) {
		*calls = append(*calls, strings.Join(args, " "))
		if len(args) >= 2 && args[0] == "direct" && args[1] == "on" {
			if failDirect {
				return "", "no user token", errors.New("WTSQueryUserToken: ERROR_NO_TOKEN")
			}
			return "ok", "", nil
		}
		if len(args) >= 2 && args[0] == "direct" && args[1] == "rotate-token" {
			return "token: ephem_tok_1234567890", "", nil
		}
		if len(args) >= 1 && args[0] == "start" {
			return "tailrtc: 7445", "", nil
		}
		return "ok", "", nil
	}
}

func TestShouldUseSystemContextForUnattended(t *testing.T) {
	cases := []struct {
		user  string
		state string
		want  bool
	}{
		{user: "", state: "no_user", want: true},
		{user: `AZO\cow-user`, state: "locked", want: true},
		{user: `AZO\cow-user`, state: "offline", want: true},
		{user: `AZO\cow-user`, state: "active", want: false},
		{user: "", state: "active", want: true},
	}
	for _, tc := range cases {
		if got := shouldUseSystemContextForUnattended(tc.user, tc.state); got != tc.want {
			t.Fatalf("shouldUseSystemContextForUnattended(%q, %q) = %v, want %v", tc.user, tc.state, got, tc.want)
		}
	}
}

func TestHandleStartSession_AttendedAlwaysUsesUserContext(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:13478"
	plat := &mockPlatform{
		consentGranted: true,
		consoleUser:    `AZO\cow-user`,
		consoleState:   "locked",
	}
	ag := NewAgent(cfg, "", "1.0.0", plat)

	var userCalls, sysCalls []string
	ag.SetTailRemoteExecutor(recordingExecutor(&userCalls, false))
	ag.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls, false))

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	sessID := protocol.NewUUID()
	go ag.handleStartSession(context.Background(), "req-att", protocol.StartSessionCommand{
		SessionID:      sessID,
		TechnicianName: "Tech",
		TicketRef:      "INC-100",
		SessionMode:    protocol.SessionModeAttended,
		RelayHMACKey:   "00112233445566778899aabbccddeeff",
		ExpiresAt:      time.Now().Add(time.Minute),
	})

	ev1 := readEnvelopeTimeout(t, c2)
	if ev1.Type != protocol.MsgConsentResult {
		t.Fatalf("expected CONSENT_RESULT, got %s", ev1.Type)
	}
	ev2 := readEnvelopeTimeout(t, c2)
	if ev2.Type != protocol.MsgSessionReady {
		t.Fatalf("expected SESSION_READY, got %s", ev2.Type)
	}

	if len(sysCalls) != 0 {
		t.Fatalf("attended mode must NEVER invoke systemExecFn, got %v", sysCalls)
	}
	if len(userCalls) == 0 {
		t.Fatal("expected attended mode to invoke userExecFn")
	}

	go ag.stopActiveSession(sessID, "done")
	ev3 := readEnvelopeTimeout(t, c2)
	if ev3.Type != protocol.MsgSessionStopped {
		t.Fatalf("expected SESSION_STOPPED, got %s", ev3.Type)
	}
	if len(sysCalls) != 0 {
		t.Fatalf("attended stop must NEVER invoke systemExecFn, got %v", sysCalls)
	}
}

func TestHandleStartSession_UnattendedActiveUsesUserContext(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:13478"
	plat := &mockPlatform{
		consoleUser:  `AZO\cow-user`,
		consoleState: "active",
	}
	ag := NewAgent(cfg, "", "1.0.0", plat)

	var userCalls, sysCalls []string
	ag.SetTailRemoteExecutor(recordingExecutor(&userCalls, false))
	ag.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls, false))

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	sessID := protocol.NewUUID()
	go ag.handleStartSession(context.Background(), "req-unatt-act", protocol.StartSessionCommand{
		SessionID:      sessID,
		TechnicianName: "Tech",
		TicketRef:      "INC-101",
		SessionMode:    protocol.SessionModeUnattended,
		ApprovedByUser: `AZO\cow-user`,
		RelayHMACKey:   "00112233445566778899aabbccddeeff",
		ExpiresAt:      time.Now().Add(time.Minute),
	})

	ev := readEnvelopeTimeout(t, c2)
	if ev.Type != protocol.MsgSessionReady {
		t.Fatalf("expected SESSION_READY, got %s", ev.Type)
	}
	if len(sysCalls) != 0 || len(userCalls) != 3 {
		t.Fatalf("expected 3 userCalls and 0 sysCalls, got user=%v sys=%v", userCalls, sysCalls)
	}

	go ag.stopActiveSession(sessID, "done")
	_ = readEnvelopeTimeout(t, c2)
}

func TestHandleStartSession_UnattendedLockedOrLoggedOutUsesSystemFallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		user  string
		state string
	}{
		{name: "locked", user: `AZO\cow-user`, state: "locked"},
		{name: "logged_out", user: "", state: "no_user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultAgentConfig()
			cfg.Console.UDPRelay = "127.0.0.1:13478"
			plat := &mockPlatform{
				consoleUser:  tc.user,
				consoleState: tc.state,
			}
			ag := NewAgent(cfg, "", "1.0.0", plat)

			var userCalls, sysCalls []string
			ag.SetTailRemoteExecutor(recordingExecutor(&userCalls, false))
			ag.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls, false))

			c1, c2 := net.Pipe()
			defer func() {
				_ = c1.Close()
				_ = c2.Close()
			}()
			ag.SetControlConn(c1)

			sessID := protocol.NewUUID()
			go ag.handleStartSession(context.Background(), "req-sys", protocol.StartSessionCommand{
				SessionID:      sessID,
				TechnicianName: "Tech",
				TicketRef:      "INC-102",
				SessionMode:    protocol.SessionModeUnattended,
				ApprovedByUser: `AZO\cow-user`,
				RelayHMACKey:   "00112233445566778899aabbccddeeff",
				ExpiresAt:      time.Now().Add(time.Minute),
			})

			ev := readEnvelopeTimeout(t, c2)
			if ev.Type != protocol.MsgSessionReady {
				t.Fatalf("expected SESSION_READY, got %s", ev.Type)
			}
			if len(userCalls) != 0 {
				t.Fatalf("expected 0 userCalls when %s, got %v", tc.name, userCalls)
			}
			if len(sysCalls) != 3 {
				t.Fatalf("expected 3 sysCalls (direct on, rotate-token, start), got %v", sysCalls)
			}

			// Verify MsgRotateToken uses the same SYSTEM context as the active session.
			rotEnv, _ := protocol.NewEnvelope(protocol.MsgRotateToken, "req-rot", protocol.RotateTokenCommand{SessionID: sessID})
			go ag.HandleEnvelope(context.Background(), rotEnv)
			rotReady := readEnvelopeTimeout(t, c2)
			if rotReady.Type != protocol.MsgSessionReady {
				t.Fatalf("expected SESSION_READY after rotate, got %s", rotReady.Type)
			}

			go ag.stopActiveSession(sessID, "done")
			stopEv := readEnvelopeTimeout(t, c2)
			if stopEv.Type != protocol.MsgSessionStopped {
				t.Fatalf("expected SESSION_STOPPED, got %s", stopEv.Type)
			}
			if len(userCalls) != 0 {
				t.Fatalf("expected 0 userCalls through full lifecycle, got %v", userCalls)
			}
			// 3 start + 1 rotate command + 2 teardown (stop + rotate-token) = 6
			if len(sysCalls) != 6 {
				t.Fatalf("expected 6 sysCalls through full lifecycle, got %v", sysCalls)
			}
		})
	}
}

func TestHandleStartSession_UnattendedRetriesSystemFallbackOnUserTokenError(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:13478"
	plat := &mockPlatform{
		consoleUser:  `AZO\cow-user`,
		consoleState: "active",
	}
	ag := NewAgent(cfg, "", "1.0.0", plat)

	var userCalls, sysCalls []string
	ag.SetTailRemoteExecutor(recordingExecutor(&userCalls, true))
	ag.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls, false))

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	sessID := protocol.NewUUID()
	go ag.handleStartSession(context.Background(), "req-retry", protocol.StartSessionCommand{
		SessionID:      sessID,
		TechnicianName: "Tech",
		TicketRef:      "INC-103",
		SessionMode:    protocol.SessionModeUnattended,
		ApprovedByUser: `AZO\cow-user`,
		RelayHMACKey:   "00112233445566778899aabbccddeeff",
		ExpiresAt:      time.Now().Add(time.Minute),
	})

	ev := readEnvelopeTimeout(t, c2)
	if ev.Type != protocol.MsgSessionReady {
		t.Fatalf("expected SESSION_READY after SYSTEM fallback retry, got %s", ev.Type)
	}
	if len(userCalls) != 1 || len(sysCalls) != 3 {
		t.Fatalf("expected 1 failed user direct-on + 3 sysCalls, got user=%v sys=%v", userCalls, sysCalls)
	}

	go ag.stopActiveSession(sessID, "done")
	_ = readEnvelopeTimeout(t, c2)
}

func TestHandleStartSession_UnattendedRespectsDisallowSystemFallback(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:13478"
	plat := &mockPlatform{
		consoleUser:  "",
		consoleState: "locked",
	}
	ag := NewAgent(cfg, "", "1.0.0", plat)

	var userCalls, sysCalls []string
	ag.SetTailRemoteExecutor(recordingExecutor(&userCalls, true))
	ag.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls, false))

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	sessID := protocol.NewUUID()
	go ag.handleStartSession(context.Background(), "req-no-sys", protocol.StartSessionCommand{
		SessionID:              sessID,
		TechnicianName:         "Tech",
		TicketRef:              "INC-104",
		SessionMode:            protocol.SessionModeUnattended,
		ApprovedByUser:         `AZO\cow-user`,
		RelayHMACKey:           "00112233445566778899aabbccddeeff",
		DisallowSystemFallback: true,
		ExpiresAt:              time.Now().Add(time.Minute),
	})

	ev := readEnvelopeTimeout(t, c2)
	if ev.Type != protocol.MsgSessionStopped {
		t.Fatalf("expected SESSION_STOPPED when SYSTEM fallback is disallowed, got %s", ev.Type)
	}
	var stopped protocol.SessionStoppedEvent
	if err := json.Unmarshal(ev.Payload, &stopped); err != nil {
		t.Fatalf("unmarshal stopped: %v", err)
	}
	if stopped.Reason != "tailremote_direct_failed" {
		t.Fatalf("expected reason tailremote_direct_failed, got %q", stopped.Reason)
	}
	if len(sysCalls) != 0 {
		t.Fatalf("expected 0 SYSTEM fallback calls when DisallowSystemFallback=true, got %v", sysCalls)
	}
}

func TestHandleStartSession_UnattendedRejectsMissingApprovedByUser(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:13478"
	plat := &mockPlatform{
		consoleUser:  `AZO\cow-user`,
		consoleState: "active",
	}
	ag := NewAgent(cfg, "", "1.0.0", plat)

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	go ag.handleStartSession(context.Background(), "req-no-approver", protocol.StartSessionCommand{
		SessionID:      protocol.NewUUID(),
		TechnicianName: "Tech",
		TicketRef:      "INC-105",
		SessionMode:    protocol.SessionModeUnattended,
		RelayHMACKey:   "00112233445566778899aabbccddeeff",
		ExpiresAt:      time.Now().Add(time.Minute),
	})

	ev := readEnvelopeTimeout(t, c2)
	if ev.Type != protocol.MsgSessionStopped {
		t.Fatalf("expected SESSION_STOPPED when approved_by_user is missing, got %s", ev.Type)
	}
	var stopped protocol.SessionStoppedEvent
	if err := json.Unmarshal(ev.Payload, &stopped); err != nil {
		t.Fatalf("unmarshal stopped: %v", err)
	}
	if stopped.Reason != "missing_approving_user" {
		t.Fatalf("expected reason missing_approving_user, got %q", stopped.Reason)
	}
}

func TestHandleStartSession_AttendedAllowRemoteUACControlUsesSystemContextAndFallsBack(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:13478"
	plat := &mockPlatform{
		consoleUser:    `CORP\alice`,
		consoleState:   "active",
		consentGranted: true,
	}

	// 1. Attended with AllowRemoteUACControl=true uses console SYSTEM context after user consent.
	ag1 := NewAgent(cfg, "", "1.0.0", plat)
	var userCalls1, sysCalls1 []string
	ag1.SetTailRemoteExecutor(recordingExecutor(&userCalls1, false))
	ag1.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls1, false))
	c1a, c1b := net.Pipe()
	defer func() {
		_ = c1a.Close()
		_ = c1b.Close()
	}()
	ag1.SetControlConn(c1a)

	sess1 := protocol.NewUUID()
	go ag1.handleStartSession(context.Background(), "req-uac-sys", protocol.StartSessionCommand{
		SessionID:             sess1,
		TechnicianName:        "Tech",
		TicketRef:             "INC-201",
		SessionMode:           protocol.SessionModeAttended,
		RelayHMACKey:          "00112233445566778899aabbccddeeff",
		AllowRemoteUACControl: true,
		ExpiresAt:             time.Now().Add(time.Minute),
	})
	if ev := readEnvelopeTimeout(t, c1b); ev.Type != protocol.MsgConsentResult {
		t.Fatalf("expected CONSENT_RESULT first, got %s", ev.Type)
	}
	if ev := readEnvelopeTimeout(t, c1b); ev.Type != protocol.MsgSessionReady {
		t.Fatalf("expected SESSION_READY, got %s", ev.Type)
	}
	if len(userCalls1) != 0 || len(sysCalls1) != 3 {
		t.Fatalf("expected 0 userCalls and 3 sysCalls (direct/rotate/start), got user=%v sys=%v", userCalls1, sysCalls1)
	}
	go ag1.stopActiveSession(sess1, "done")
	_ = readEnvelopeTimeout(t, c1b)
	if len(sysCalls1) != 5 {
		t.Fatalf("expected stop + rotate via sysCalls on close, got sys=%v", sysCalls1)
	}

	// 2. Attended with AllowRemoteUACControl=true falls back cleanly to user context if SYSTEM fails.
	ag2 := NewAgent(cfg, "", "1.0.0", plat)
	var userCalls2, sysCalls2 []string
	ag2.SetTailRemoteExecutor(recordingExecutor(&userCalls2, false))
	ag2.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls2, true))
	c2a, c2b := net.Pipe()
	defer func() {
		_ = c2a.Close()
		_ = c2b.Close()
	}()
	ag2.SetControlConn(c2a)

	sess2 := protocol.NewUUID()
	go ag2.handleStartSession(context.Background(), "req-uac-fallback", protocol.StartSessionCommand{
		SessionID:             sess2,
		TechnicianName:        "Tech",
		TicketRef:             "INC-202",
		SessionMode:           protocol.SessionModeAttended,
		RelayHMACKey:          "00112233445566778899aabbccddeeff",
		AllowRemoteUACControl: true,
		ExpiresAt:             time.Now().Add(time.Minute),
	})
	if ev := readEnvelopeTimeout(t, c2b); ev.Type != protocol.MsgConsentResult {
		t.Fatalf("expected CONSENT_RESULT first, got %s", ev.Type)
	}
	if ev := readEnvelopeTimeout(t, c2b); ev.Type != protocol.MsgSessionReady {
		t.Fatalf("expected SESSION_READY after fallback, got %s", ev.Type)
	}
	if len(sysCalls2) != 1 || len(userCalls2) != 3 {
		t.Fatalf("expected 1 failed sys direct + 3 userCalls, got sys=%v user=%v", sysCalls2, userCalls2)
	}
	go ag2.stopActiveSession(sess2, "done")
	_ = readEnvelopeTimeout(t, c2b)

	// 3. Attended with AllowRemoteUACControl=false stays strictly in user context (0 SYSTEM calls).
	ag3 := NewAgent(cfg, "", "1.0.0", plat)
	var userCalls3, sysCalls3 []string
	ag3.SetTailRemoteExecutor(recordingExecutor(&userCalls3, false))
	ag3.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls3, false))
	c3a, c3b := net.Pipe()
	defer func() {
		_ = c3a.Close()
		_ = c3b.Close()
	}()
	ag3.SetControlConn(c3a)

	sess3 := protocol.NewUUID()
	go ag3.handleStartSession(context.Background(), "req-uac-off", protocol.StartSessionCommand{
		SessionID:             sess3,
		TechnicianName:        "Tech",
		TicketRef:             "INC-203",
		SessionMode:           protocol.SessionModeAttended,
		RelayHMACKey:          "00112233445566778899aabbccddeeff",
		AllowRemoteUACControl: false,
		ExpiresAt:             time.Now().Add(time.Minute),
	})
	if ev := readEnvelopeTimeout(t, c3b); ev.Type != protocol.MsgConsentResult {
		t.Fatalf("expected CONSENT_RESULT, got %s", ev.Type)
	}
	if ev := readEnvelopeTimeout(t, c3b); ev.Type != protocol.MsgSessionReady {
		t.Fatalf("expected SESSION_READY, got %s", ev.Type)
	}
	if len(sysCalls3) != 0 || len(userCalls3) != 3 {
		t.Fatalf("expected 0 sysCalls and 3 userCalls, got sys=%v user=%v", sysCalls3, userCalls3)
	}
	go ag3.stopActiveSession(sess3, "done")
	_ = readEnvelopeTimeout(t, c3b)
}

func TestHandleServerDisconnect_ClosesActiveBannerAndNotifiesUser(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:13478"
	plat := &mockPlatform{
		consoleUser:  `CORP\alice`,
		consoleState: "active",
	}
	ag := NewAgent(cfg, "", "1.0.0", plat)

	var userCalls, sysCalls []string
	ag.SetTailRemoteExecutor(recordingExecutor(&userCalls, false))
	ag.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls, false))

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	banner := &fakeBanner{}
	ag.mu.Lock()
	ag.activeSession = &activeSessionState{
		id:     protocol.NewUUID(),
		mode:   protocol.SessionModeAttended,
		banner: banner,
	}
	ag.mu.Unlock()

	ag.handleServerDisconnect(true)

	ag.mu.Lock()
	activeAfter := ag.activeSession
	ctrlAfter := ag.ctrlStream
	ag.mu.Unlock()
	if activeAfter != nil {
		t.Fatal("expected activeSession cleared on server disconnect")
	}
	if ctrlAfter != nil {
		t.Fatal("expected ctrlStream cleared on server disconnect")
	}
	if !banner.closed.Load() {
		t.Fatal("expected active desktop banner closed on server disconnect")
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		plat.mu.Lock()
		notices := plat.disconnectNotices
		killed := plat.killedCount
		plat.mu.Unlock()
		if notices == 1 && killed >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected 1 disconnect notice and >=1 tailremote kill, got notices=%d killed=%d", notices, killed)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Disconnecting with no active session should NOT trigger a user popup.
	ag.handleServerDisconnect(true)
	time.Sleep(30 * time.Millisecond)
	plat.mu.Lock()
	noticesNoSess := plat.disconnectNotices
	plat.mu.Unlock()
	if noticesNoSess != 1 {
		t.Fatalf("expected disconnectNotices to stay 1 when idle, got %d", noticesNoSess)
	}

	// Shutdown disconnect (notifyUser=false) closes the active banner without popping up an error dialog.
	banner2 := &fakeBanner{}
	ag.SetControlConn(c1)
	ag.mu.Lock()
	ag.activeSession = &activeSessionState{
		id:     protocol.NewUUID(),
		mode:   protocol.SessionModeAttended,
		banner: banner2,
	}
	ag.mu.Unlock()

	ag.handleServerDisconnect(false)
	time.Sleep(30 * time.Millisecond)
	if !banner2.closed.Load() {
		t.Fatal("expected shutdown disconnect to close active banner")
	}
	plat.mu.Lock()
	noticesShutdown := plat.disconnectNotices
	plat.mu.Unlock()
	if noticesShutdown != 1 {
		t.Fatalf("expected disconnectNotices to stay 1 on shutdown, got %d", noticesShutdown)
	}
}

func TestHandleStartSession_BannerUserDisconnectStopsSession(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:13478"
	plat := &mockPlatform{
		consoleUser:    `CORP\alice`,
		consoleState:   "active",
		consentGranted: true,
	}
	ag := NewAgent(cfg, "", "1.0.0", plat)

	var userCalls, sysCalls []string
	ag.SetTailRemoteExecutor(recordingExecutor(&userCalls, false))
	ag.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls, false))

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	sessID := protocol.NewUUID()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ag.handleStartSession(context.Background(), "req-disc", protocol.StartSessionCommand{
			SessionID:      sessID,
			SessionMode:    protocol.SessionModeAttended,
			TechnicianName: "Alice",
			TicketRef:      "INC-700",
			RelayHMACKey:   "00112233445566778899aabbccddeeff",
			ExpiresAt:      time.Now().UTC().Add(15 * time.Minute),
		})
	}()

	evConsent := readEnvelopeTimeout(t, c2)
	if evConsent.Type != protocol.MsgConsentResult {
		t.Fatalf("expected CONSENT_RESULT, got %s", evConsent.Type)
	}
	evReady := readEnvelopeTimeout(t, c2)
	if evReady.Type != protocol.MsgSessionReady {
		t.Fatalf("expected SESSION_READY, got %s", evReady.Type)
	}
	<-done

	plat.mu.Lock()
	banner := plat.banner
	plat.mu.Unlock()
	if banner == nil {
		t.Fatal("expected active session banner to be created")
	}

	banner.triggerDisconnect()

	evStop := readEnvelopeTimeout(t, c2)
	if evStop.Type != protocol.MsgSessionStopped {
		t.Fatalf("expected SESSION_STOPPED after banner disconnect click, got %s", evStop.Type)
	}
	var stopped protocol.SessionStoppedEvent
	if err := evStop.DecodePayload(&stopped); err != nil {
		t.Fatalf("DecodePayload(SESSION_STOPPED): %v", err)
	}
	if stopped.SessionID != sessID || stopped.Reason != "user_disconnected" {
		t.Fatalf("unexpected SESSION_STOPPED payload: %+v", stopped)
	}

	ag.mu.Lock()
	activeAfter := ag.activeSession
	ag.mu.Unlock()
	if activeAfter != nil {
		t.Fatal("expected activeSession cleared after banner disconnect")
	}
	if !banner.closed.Load() {
		t.Fatal("expected banner Close() called after user disconnect")
	}
	plat.mu.Lock()
	killed := plat.killedCount
	plat.mu.Unlock()
	if killed < 1 {
		t.Fatalf("expected TailRemote processes killed on user disconnect, got %d", killed)
	}
}

func TestHandleStartSession_BannerTracksViewerConnectionState(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	cfg.Console.UDPRelay = "127.0.0.1:13478"
	plat := &mockPlatform{
		consoleUser:    `CORP\alice`,
		consoleState:   "active",
		consentGranted: true,
	}
	ag := NewAgent(cfg, "", "1.0.0", plat)

	var userCalls, sysCalls []string
	ag.SetTailRemoteExecutor(recordingExecutor(&userCalls, false))
	ag.SetTailRemoteSystemExecutor(recordingExecutor(&sysCalls, false))

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	sessID := protocol.NewUUID()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ag.handleStartSession(context.Background(), "req-conn-state", protocol.StartSessionCommand{
			SessionID:      sessID,
			SessionMode:    protocol.SessionModeAttended,
			TechnicianName: "Alice",
			TicketRef:      "INC-701",
			RelayHMACKey:   "00112233445566778899aabbccddeeff",
			ExpiresAt:      time.Now().UTC().Add(15 * time.Minute),
		})
	}()

	_ = readEnvelopeTimeout(t, c2) // CONSENT_RESULT
	_ = readEnvelopeTimeout(t, c2) // SESSION_READY
	<-done

	plat.mu.Lock()
	banner := plat.banner
	plat.mu.Unlock()
	if banner == nil {
		t.Fatal("expected banner created")
	}
	if banner.connected.Load() {
		t.Fatal("expected banner initially Approved (connected=false)")
	}

	ag.relay.activeWS.Store(1)
	deadline := time.Now().Add(2 * time.Second)
	for !banner.connected.Load() {
		if time.Now().After(deadline) {
			t.Fatal("expected banner to switch to Connected when active viewer appears")
		}
		time.Sleep(25 * time.Millisecond)
	}

	ag.relay.activeWS.Store(0)
	deadline = time.Now().Add(2 * time.Second)
	for banner.connected.Load() {
		if time.Now().After(deadline) {
			t.Fatal("expected banner to revert to Approved when viewer disconnects")
		}
		time.Sleep(25 * time.Millisecond)
	}

	banner.triggerDisconnect()
	_ = readEnvelopeTimeout(t, c2) // SESSION_VIEWER_STATE / SESSION_STOPPED
}

func TestHandleStopSession_CloseElevatedAppsOption(t *testing.T) {
	ag := NewAgent(config.DefaultAgentConfig(), "", "dev", &mockPlatform{})
	sessKeep := "sess-keep-apps"
	ag.mu.Lock()
	ag.activeSession = &activeSessionState{id: sessKeep}
	ag.activeElevatedApps = map[string]*managedElevatedApp{
		"app-keep": {info: protocol.ElevatedAppInfo{AppID: "app-keep"}},
	}
	ag.mu.Unlock()

	envKeep, err := protocol.NewEnvelope(protocol.MsgStopSession, "", protocol.StopSessionCommand{
		SessionID:         sessKeep,
		Reason:            "technician_stopped",
		CloseElevatedApps: false,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(keep): %v", err)
	}
	ag.HandleEnvelope(context.Background(), envKeep)
	if got := len(ag.listElevatedApps()); got != 1 {
		t.Fatalf("expected elevated app preserved when CloseElevatedApps=false, got %d", got)
	}

	sessKill := "sess-kill-apps"
	ag.mu.Lock()
	ag.activeSession = &activeSessionState{id: sessKill}
	ag.mu.Unlock()
	envKill, err := protocol.NewEnvelope(protocol.MsgStopSession, "", protocol.StopSessionCommand{
		SessionID:         sessKill,
		Reason:            "technician_stopped",
		CloseElevatedApps: true,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(kill): %v", err)
	}
	ag.HandleEnvelope(context.Background(), envKill)
	if got := len(ag.listElevatedApps()); got != 0 {
		t.Fatalf("expected elevated apps killed when CloseElevatedApps=true, got %d", got)
	}
}

func TestHandleStartSession_RejectsDifferentUserForUnattendedGrant(t *testing.T) {
	cfg := config.DefaultAgentConfig()
	plat := &mockPlatform{
		consoleUser:  `CORP\other-user`,
		consoleState: "active",
	}
	ag := NewAgent(cfg, "", "1.0.0", plat)

	var launched int
	ag.SetTailRemoteExecutor(func(string, []string) (string, string, error) {
		launched++
		return "", "", nil
	})
	ag.SetTailRemoteSystemExecutor(func(string, []string) (string, string, error) {
		launched++
		return "", "", nil
	})

	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()
	ag.SetControlConn(c1)

	sessID := protocol.NewUUID()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ag.handleStartSession(context.Background(), "req-diff-user", protocol.StartSessionCommand{
			SessionID:      sessID,
			SessionMode:    protocol.SessionModeUnattended,
			ApprovedByUser: `CORP\jdoe`,
			TechnicianName: "Alice",
			TicketRef:      "INC-888",
			ExpiresAt:      time.Now().UTC().Add(15 * time.Minute),
		})
	}()

	env := readEnvelopeTimeout(t, c2)
	<-done
	if env.Type != protocol.MsgSessionStopped {
		t.Fatalf("expected MsgSessionStopped, got %s", env.Type)
	}
	var stopped protocol.SessionStoppedEvent
	if err := env.DecodePayload(&stopped); err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if stopped.SessionID != sessID || stopped.Reason != "different_user_logged_in" {
		t.Fatalf("unexpected SessionStoppedEvent: %+v", stopped)
	}
	if launched != 0 {
		t.Fatalf("expected TailRemote not launched, got %d calls", launched)
	}
}
