package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"tier2-support/internal/branding"
	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

// BannerHandle represents a running active-session desktop banner process.
type BannerHandle io.Closer

// DisconnectableBanner is optionally implemented by BannerHandle implementations that
// allow the endpoint user to end the active support session from the desktop banner.
type DisconnectableBanner interface {
	BannerHandle
	DisconnectRequested() <-chan struct{}
}

// ConnectionAwareBanner is optionally implemented by BannerHandle implementations that
// visually distinguish between an approved session and an actively connected viewer.
type ConnectionAwareBanner interface {
	SetConnected(connected bool)
}

// UnattendedUIDecision holds the client user's response from the maintenance-window dialog.
type UnattendedUIDecision struct {
	Granted        bool      `json:"granted"`
	ApprovedByUser string    `json:"approved_by_user"`
	ApprovedStart  time.Time `json:"approved_start"`
	ApprovedEnd    time.Time `json:"approved_end"`
	UserAdjusted   bool      `json:"user_adjusted"`
	UnlockPassword string    `json:"unlock_password,omitempty"`
	Reason         string    `json:"reason"`
}

// PlatformOps abstracts OS-specific Windows desktop, integrity, and update operations for testability.
type PlatformOps interface {
	VerifyTailRemote(binPath, expectedSHA256, expectedThumbprint string) error
	IsTailRemoteRunning() bool
	KillTailRemoteProcesses() error
	CheckRogueListeners(port int, sessionActive bool, tailRemoteBinPath string) (bool, string, error)
	EnsureTailRemoteFirewallBlock(binPath string) error
	DisableTailRemoteStartup() error
	GetActiveConsoleUser() (username, sessionState string)
	SetUIOptions(opts UIOptions)
	PromptAttendedConsent(techName, ticketRef, reason string, timeoutSeconds int) (granted bool, denyReason string, err error)
	PromptUnattendedApproval(techName, ticketRef, reason string, proposedStart, proposedEnd time.Time, maxWindowHours, timeoutSeconds int, allowUserUnlock bool) (UnattendedUIDecision, error)
	ShowBanner(techName, ticketRef string, unattended bool) (BannerHandle, error)
	ShowDisconnectNotice(title, heading, message string) error
	ApplyUpdate(ctx context.Context, httpClient *http.Client, cfg *config.AgentConfig, configPath string, cmd protocol.DeployUpdateCommand) error
}

type contextAwareUnattendedPrompter interface {
	PromptUnattendedApprovalContext(ctx context.Context, techName, ticketRef, reason string, proposedStart, proposedEnd time.Time, maxWindowHours, timeoutSeconds int, allowUserUnlock bool) (UnattendedUIDecision, error)
}

type versionAwareUpdater interface {
	ApplyUpdateWithVersion(ctx context.Context, httpClient *http.Client, cfg *config.AgentConfig, configPath, currentVersion string, cmd protocol.DeployUpdateCommand) error
}

type activeSessionState struct {
	id             string
	mode           string
	approvedByUser string
	runAsSystem    bool
	expiresAt      time.Time
	banner         BannerHandle
	cancelTimer    context.CancelFunc
}

// Agent runs on managed endpoints, maintaining outbound mTLS+yamux control, heartbeat, watchdog, and session enforcement.
type Agent struct {
	cfg        *config.AgentConfig
	configPath string
	version    string
	tr         *TailRemoteCLI
	relay      *RelayClient
	platform   PlatformOps
	httpClient *http.Client

	healthy atomic.Bool

	mu                   sync.Mutex
	ctrlStream           net.Conn
	ctrlWriteMu          sync.Mutex
	logForwarder         *LogForwarder
	activeSession        *activeSessionState
	sessionStarting      bool
	startCancel          context.CancelFunc
	killEpoch            uint64
	lastSessionEndedAt   time.Time
	unattendedPromptOpen bool
	pendingGrantID       string
	pendingPromptCancel  context.CancelFunc
	consoleBranding      *protocol.SyncBrandingCommand
	activeTerminals      map[string]context.CancelFunc
	activeFileWorkers    map[string]context.CancelFunc
	activeElevatedApps   map[string]*managedElevatedApp
	uacBroker            *UACBroker
	termStreamHook       func(context.Context, net.Conn)
	fileStreamHook       func(context.Context, net.Conn)
	appStreamHook        func(context.Context, net.Conn)
	uacStreamHook        func(context.Context, net.Conn)
	uacTypeHook          func(*protocol.PAMCredentials, string) (string, error)
	uacSASHook           func() (string, error)
}

// SetTerminalStreamHandler overrides incoming T2TR sub-stream handling (primarily for unit tests).
func (a *Agent) SetTerminalStreamHandler(fn func(context.Context, net.Conn)) {
	a.mu.Lock()
	a.termStreamHook = fn
	a.mu.Unlock()
}

// SetFileStreamHandler overrides incoming T2FS sub-stream handling (primarily for unit tests).
func (a *Agent) SetFileStreamHandler(fn func(context.Context, net.Conn)) {
	a.mu.Lock()
	a.fileStreamHook = fn
	a.mu.Unlock()
}

// SetElevatedAppStreamHandler overrides incoming T2EA sub-stream handling (primarily for unit tests).
func (a *Agent) SetElevatedAppStreamHandler(fn func(context.Context, net.Conn)) {
	a.mu.Lock()
	a.appStreamHook = fn
	a.mu.Unlock()
}

// SetUACStreamHandler overrides incoming T2UA sub-stream handling (primarily for unit tests).
func (a *Agent) SetUACStreamHandler(fn func(context.Context, net.Conn)) {
	a.mu.Lock()
	a.uacStreamHook = fn
	a.mu.Unlock()
}

func (a *Agent) registerTerminalCancel(id string, cancel context.CancelFunc) {
	a.mu.Lock()
	if a.activeTerminals == nil {
		a.activeTerminals = make(map[string]context.CancelFunc)
	}
	a.activeTerminals[id] = cancel
	a.mu.Unlock()
}

func (a *Agent) unregisterTerminalCancel(id string) {
	a.mu.Lock()
	delete(a.activeTerminals, id)
	a.mu.Unlock()
}

// killAllTerminals terminates every active managed terminal session on the endpoint.
func (a *Agent) killAllTerminals() {
	a.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(a.activeTerminals))
	for _, fn := range a.activeTerminals {
		if fn != nil {
			cancels = append(cancels, fn)
		}
	}
	a.activeTerminals = nil
	a.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

// SetLogForwarder attaches a LogForwarder whose buffered slog events are streamed over yamux Stream 1 while connected.
func (a *Agent) SetLogForwarder(f *LogForwarder) {
	a.mu.Lock()
	a.logForwarder = f
	a.mu.Unlock()
}

func (a *Agent) hasActiveSession() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.activeSession != nil
}

func (a *Agent) isUnattendedPromptOpen() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unattendedPromptOpen
}

func (a *Agent) recordSessionActivityEnd() {
	a.mu.Lock()
	a.lastSessionEndedAt = time.Now().UTC()
	a.mu.Unlock()
}

func (a *Agent) registerFileWorkerCancel(id string, cancel context.CancelFunc) {
	a.mu.Lock()
	if a.activeFileWorkers == nil {
		a.activeFileWorkers = make(map[string]context.CancelFunc)
	}
	a.activeFileWorkers[id] = cancel
	a.mu.Unlock()
}

func (a *Agent) unregisterFileWorkerCancel(id string) {
	a.mu.Lock()
	delete(a.activeFileWorkers, id)
	a.mu.Unlock()
}

func (a *Agent) killAllFileWorkers() {
	a.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(a.activeFileWorkers))
	for _, fn := range a.activeFileWorkers {
		if fn != nil {
			cancels = append(cancels, fn)
		}
	}
	a.activeFileWorkers = nil
	a.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

// CheckActiveUnattendedUser stops an active unattended session immediately if a different user logs in or unlocks.
func (a *Agent) CheckActiveUnattendedUser() {
	a.mu.Lock()
	sess := a.activeSession
	a.mu.Unlock()
	if sess == nil || sess.mode != protocol.SessionModeUnattended {
		return
	}
	user, state := a.platform.GetActiveConsoleUser()
	if !isUserSessionAllowedForGrant(sess.approvedByUser, user, state) {
		slog.Warn("stopping unattended session because another user signed into the console",
			"session_id", sess.id,
			"approved_by_user", sess.approvedByUser,
			"active_user", user,
			"session_state", state,
		)
		a.stopActiveSession(sess.id, "different_user_logged_in")
	}
}

// NewAgent builds an Agent wired to TailRemoteCLI, RelayClient, and the OS PlatformOps.
func NewAgent(cfg *config.AgentConfig, configPath, version string, platform PlatformOps) *Agent {
	if platform == nil {
		platform = &defaultPlatformOps{}
	}
	tr := NewTailRemoteCLI(cfg.TailRemote.BinPath)
	if cfg.TailRemote.ExpectedSHA256 != "" || cfg.TailRemote.ExpectedSignerThumbprint != "" {
		RegisterIntegrityGate(cfg.TailRemote.BinPath, cfg.TailRemote.ExpectedSHA256, cfg.TailRemote.ExpectedSignerThumbprint)
	}
	relay := NewRelayClient()
	if cfg.TailRemote.BinPath != "" {
		relay.SetExpectedTailRemotePath(cfg.TailRemote.BinPath)
	}
	ag := &Agent{
		cfg:        cfg,
		configPath: configPath,
		version:    version,
		tr:         tr,
		relay:      relay,
		platform:   platform,
	}
	ag.applyEffectiveUI()
	return ag
}

func (a *Agent) applyEffectiveUI() {
	opts := UIOptions{
		Language:         a.cfg.UI.Language,
		OrganizationName: a.cfg.UI.OrganizationName,
		Texts:            a.cfg.UI.Texts,
	}
	if logoPath := strings.TrimSpace(a.cfg.UI.LogoPath); logoPath != "" {
		candidates := []string{filepath.Clean(logoPath)}
		if !filepath.IsAbs(logoPath) && a.configPath != "" {
			candidates = append([]string{filepath.Join(filepath.Dir(a.configPath), logoPath)}, candidates...)
		}
		for _, c := range candidates {
			if raw, err := os.ReadFile(c); err == nil {
				if _, valErr := branding.ValidateLogo(raw); valErr == nil {
					opts.LogoBase64 = base64.StdEncoding.EncodeToString(raw)
					break
				}
			}
		}
	}

	a.mu.Lock()
	cb := a.consoleBranding
	a.mu.Unlock()
	if cb != nil {
		if strings.TrimSpace(cb.OrganizationName) != "" {
			opts.OrganizationName = strings.TrimSpace(cb.OrganizationName)
		}
		if strings.TrimSpace(cb.Language) != "" {
			opts.Language = branding.NormalizeLanguage(cb.Language)
		}
		opts.Texts = branding.MergeTexts(opts.Texts, cb.Texts)
		if cb.HasCustomLogo && strings.TrimSpace(cb.LogoBase64) != "" {
			opts.LogoBase64 = strings.TrimSpace(cb.LogoBase64)
		}
	}
	a.platform.SetUIOptions(opts)
}

// SetTailRemoteExecutor allows tests to substitute tailremote.exe execution.
func (a *Agent) SetTailRemoteExecutor(fn SessionExecutor) {
	a.tr.SetExecutor(fn)
}

// SetTailRemoteSystemExecutor allows tests to substitute console-session SYSTEM tailremote.exe execution.
func (a *Agent) SetTailRemoteSystemExecutor(fn SessionExecutor) {
	a.tr.SetSystemExecutor(fn)
}

// SetControlConn attaches a control stream (primarily for unit tests).
func (a *Agent) SetControlConn(c net.Conn) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ctrlStream = c
}

// IsHealthy reports whether the mTLS+yamux tunnel to tier2-console is currently active.
func (a *Agent) IsHealthy() bool {
	return a.healthy.Load()
}

// Run maintains the outbound mTLS+yamux connection with exponential backoff until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	go a.StartUACPipeServer(ctx)
	if a.cfg.TailRemote.BinPath != "" {
		go func() {
			_ = a.platform.VerifyTailRemote(a.cfg.TailRemote.BinPath, a.cfg.TailRemote.ExpectedSHA256, a.cfg.TailRemote.ExpectedSignerThumbprint)
			if fwErr := a.platform.EnsureTailRemoteFirewallBlock(a.cfg.TailRemote.BinPath); fwErr != nil {
				slog.Warn("failed ensuring TailRemote inbound firewall block rule", "bin_path", a.cfg.TailRemote.BinPath, "error", fwErr)
			}
			if suErr := a.platform.DisableTailRemoteStartup(); suErr != nil {
				slog.Warn("failed disabling TailRemote launch at startup", "error", suErr)
			}
		}()
	}
	tlsCfg, err := a.buildMTLSConfig()
	if err != nil {
		return err
	}
	a.httpClient = &http.Client{
		Timeout:   60 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		slog.Debug("agent connecting to console", "ws_url", a.cfg.Console.WSURL)
		err := a.connectAndServe(ctx, tlsCfg)
		a.healthy.Store(false)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			slog.Warn("agent connection ended", "error", err)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (a *Agent) connectAndServe(ctx context.Context, tlsCfg *tls.Config) error {
	wsURL := a.cfg.Console.WSURL
	if wsURL == "" {
		return fmt.Errorf("console.ws_url is empty")
	}
	dialOpts := &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		},
	}
	wsConn, _, err := websocket.Dial(ctx, wsURL, dialOpts)
	if err != nil {
		return err
	}
	wsConn.SetReadLimit(protocol.MaxControlFrameBytes)

	netConn := websocket.NetConn(ctx, wsConn, websocket.MessageBinary)
	muxCfg := yamux.DefaultConfig()
	muxCfg.MaxStreamWindowSize = 2 * 1024 * 1024
	muxCfg.EnableKeepAlive = true
	muxCfg.KeepAliveInterval = 20 * time.Second
	muxSess, err := yamux.Client(netConn, muxCfg)
	if err != nil {
		_ = netConn.Close()
		return err
	}
	defer func() { _ = muxSess.Close() }()

	// Stream 1: typed JSON control channel.
	ctrlStream, err := muxSess.Open()
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.ctrlStream = ctrlStream
	logFwd := a.logForwarder
	a.mu.Unlock()
	a.healthy.Store(true)
	defer func() {
		a.handleServerDisconnect(ctx.Err() == nil)
	}()

	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	if logFwd != nil {
		go func() {
			ch := logFwd.Events()
			for {
				select {
				case <-subCtx.Done():
					return
				case ev := <-ch:
					a.sendEvent(protocol.MsgLogEntry, "", ev)
				}
			}
		}()
	}
	slog.Info("agent connected to console", "ws_url", wsURL)

	// Send initial heartbeat immediately, then every 15s alongside rogue-listener watchdog.
	a.sendHeartbeatAndWatchdog(subCtx)
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-subCtx.Done():
				return
			case <-ticker.C:
				a.sendHeartbeatAndWatchdog(subCtx)
			}
		}
	}()

	// Accept incoming multiplexed yamux streams:
	// T2TR -> managed terminal, T2FS -> audited file transfer, otherwise TailRemote HTTP (:7444).
	go func() {
		for {
			stream, err := muxSess.Accept()
			if err != nil {
				cancel()
				return
			}
			go a.handleIncomingStream(subCtx, stream)
		}
	}()

	// Read control commands on Stream 1.
	for {
		env, err := protocol.ReadFrame(ctrlStream)
		if err != nil {
			return err
		}
		go a.HandleEnvelope(subCtx, env)
	}
}

func (a *Agent) buildMTLSConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(a.cfg.Identity.ClientCertPath, a.cfg.Identity.ClientKeyPath)
	if err != nil {
		return nil, fmt.Errorf("loading agent mTLS keypair: %w", err)
	}
	caPEM, err := os.ReadFile(a.cfg.Identity.CACertPath)
	if err != nil {
		return nil, fmt.Errorf("reading CA cert %q: %w", a.cfg.Identity.CACertPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parsing CA cert %q", a.cfg.Identity.CACertPath)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
	}, nil
}

func (a *Agent) sendEvent(msgType, requestID string, payload any) {
	a.mu.Lock()
	ctrl := a.ctrlStream
	a.mu.Unlock()
	if ctrl == nil {
		return
	}
	env, err := protocol.NewEnvelope(msgType, requestID, payload)
	if err != nil {
		return
	}
	a.ctrlWriteMu.Lock()
	defer a.ctrlWriteMu.Unlock()
	_ = protocol.WriteFrame(ctrl, env)
}

// TriggerHeartbeat pushes an immediate heartbeat snapshot to the console when session state changes.
func (a *Agent) TriggerHeartbeat(ctx context.Context) {
	a.sendHeartbeatAndWatchdog(ctx)
}

func (a *Agent) sendHeartbeatAndWatchdog(_ context.Context) {
	a.mu.Lock()
	activeID := ""
	if a.activeSession != nil {
		activeID = a.activeSession.id
	}
	starting := a.sessionStarting
	a.mu.Unlock()

	trRunning := a.platform.IsTailRemoteRunning()
	rogue, rogueDetail, _ := a.platform.CheckRogueListeners(TailRemoteLoopbackPort, activeID != "" || starting, a.tr.BinPath())
	integrityOK := true

	if trRunning && activeID == "" && !starting {
		integrityOK = false
		_ = a.platform.KillTailRemoteProcesses()
		a.sendEvent(protocol.MsgIntegrityViolation, "", protocol.IntegrityViolationEvent{
			Code:    "UNAUTHORIZED_TAILREMOTE_PROCESS",
			Details: "tailremote.exe detected running without an active session; terminated",
		})
	}
	if rogue {
		integrityOK = false
		if rogueDetail == "" {
			rogueDetail = "TCP port 7444 bound to non-loopback interface; terminated"
		}
		if activeID != "" {
			a.stopActiveSession(activeID, "rogue_non_loopback_listener")
			activeID = ""
			trRunning = a.platform.IsTailRemoteRunning()
		} else {
			_ = a.platform.KillTailRemoteProcesses()
			trRunning = a.platform.IsTailRemoteRunning()
		}
		a.sendEvent(protocol.MsgIntegrityViolation, "", protocol.IntegrityViolationEvent{
			Code:    "ROGUE_NON_LOOPBACK_LISTENER",
			Details: rogueDetail,
		})
	}

	user, sessState := a.platform.GetActiveConsoleUser()
	a.mu.Lock()
	sessSnap := a.activeSession
	a.mu.Unlock()
	if sessSnap != nil && sessSnap.mode == protocol.SessionModeUnattended && !isUserSessionAllowedForGrant(sessSnap.approvedByUser, user, sessState) {
		slog.Warn("heartbeat guard stopping unattended session because another user signed in",
			"session_id", sessSnap.id,
			"approved_by_user", sessSnap.approvedByUser,
			"active_user", user,
			"session_state", sessState,
		)
		a.stopActiveSession(sessSnap.id, "different_user_logged_in")
		activeID = ""
		trRunning = a.platform.IsTailRemoteRunning()
	}
	hostname, _ := os.Hostname()
	a.sendEvent(protocol.MsgHeartbeat, "", protocol.HeartbeatEvent{
		MachineID:         a.cfg.Identity.MachineID,
		Hostname:          hostname,
		LANIP:             detectLANIP(),
		AgentVersion:      a.version,
		TailRemoteVersion: a.tr.Version(),
		LoggedInUser:      user,
		SessionState:      sessState,
		TailRemoteRunning: trRunning,
		IntegrityOK:       integrityOK,
		ActiveSessionID:   activeID,
	})
}

// HandleEnvelope dispatches a Console -> Agent control command.
func (a *Agent) HandleEnvelope(ctx context.Context, env protocol.Envelope) {
	slog.Debug("agent received command", "type", env.Type, "request_id", env.RequestID)
	switch env.Type {
	case protocol.MsgStartSession:
		var cmd protocol.StartSessionCommand
		if err := env.DecodePayload(&cmd); err == nil {
			a.handleStartSession(ctx, env.RequestID, cmd)
		}
	case protocol.MsgStopSession:
		var cmd protocol.StopSessionCommand
		if err := env.DecodePayload(&cmd); err == nil {
			a.stopActiveSessionWithOptions(cmd.SessionID, cmd.Reason, cmd.CloseElevatedApps)
		}
	case protocol.MsgRotateToken:
		var cmd protocol.RotateTokenCommand
		if err := env.DecodePayload(&cmd); err == nil {
			a.mu.Lock()
			sess := a.activeSession
			matches := sess != nil && (cmd.SessionID == "" || sess.id == cmd.SessionID)
			asSystem := matches && sess.runAsSystem
			a.mu.Unlock()
			if !matches {
				return
			}
			if tok, err := a.tr.RotateTokenAs(asSystem); err == nil {
				a.sendEvent(protocol.MsgSessionReady, env.RequestID, protocol.SessionReadyEvent{
					SessionID:      cmd.SessionID,
					EphemeralToken: tok,
				})
			}
		}
	case protocol.MsgUpdateRelayTarget:
		var cmd protocol.UpdateRelayTargetCommand
		if err := env.DecodePayload(&cmd); err == nil {
			_ = a.relay.UpdateUDPRelayTarget(cmd.SessionID, cmd.TailRTCIP, cmd.TailRTCPort)
		}
	case protocol.MsgRequestUnattendedApproval:
		var cmd protocol.RequestUnattendedApprovalCommand
		if err := env.DecodePayload(&cmd); err == nil {
			a.handleRequestUnattendedApproval(ctx, env.RequestID, cmd)
		}
	case protocol.MsgCancelUnattendedApproval:
		var cmd protocol.CancelUnattendedApprovalCommand
		if err := env.DecodePayload(&cmd); err == nil {
			a.cancelUnattendedApproval(cmd.GrantID)
		}
	case protocol.MsgDeployUpdate:
		var cmd protocol.DeployUpdateCommand
		if err := env.DecodePayload(&cmd); err == nil {
			var err error
			if vu, ok := a.platform.(versionAwareUpdater); ok {
				err = vu.ApplyUpdateWithVersion(ctx, a.httpClient, a.cfg, a.configPath, a.version, cmd)
			} else {
				err = a.platform.ApplyUpdate(ctx, a.httpClient, a.cfg, a.configPath, cmd)
			}
			status := "succeeded"
			errMsg := ""
			if err != nil {
				status = "failed"
				errMsg = err.Error()
			}
			a.sendEvent(protocol.MsgUpdateResult, env.RequestID, protocol.UpdateResultEvent{
				ReleaseID: cmd.ReleaseID,
				Component: cmd.Component,
				Version:   cmd.Version,
				Status:    status,
				Error:     errMsg,
			})
		}
	case protocol.MsgSyncBranding:
		var cmd protocol.SyncBrandingCommand
		if err := env.DecodePayload(&cmd); err == nil {
			a.mu.Lock()
			a.consoleBranding = &cmd
			a.mu.Unlock()
			a.applyEffectiveUI()
		}
	case protocol.MsgEmergencyKill:
		var cmd protocol.EmergencyKillCommand
		_ = env.DecodePayload(&cmd)
		a.mu.Lock()
		a.killEpoch++
		startCancel := a.startCancel
		a.startCancel = nil
		a.mu.Unlock()
		if startCancel != nil {
			startCancel()
		}
		a.cancelUnattendedApproval("")
		a.killAllTerminals()
		a.killAllFileWorkers()
		a.killAllElevatedApps()
		a.cancelStagedUAC()
		a.relay.StopUDPRelay()
		a.stopActiveSession("", "emergency_kill")
		_ = a.platform.KillTailRemoteProcesses()
	}
}

type prefixConn struct {
	net.Conn
	buf []byte
	off int
}

func (p *prefixConn) Read(dst []byte) (int, error) {
	if p.off < len(p.buf) {
		n := copy(dst, p.buf[p.off:])
		p.off += n
		if p.off == len(p.buf) {
			p.buf = nil
		}
		return n, nil
	}
	return p.Conn.Read(dst)
}

func (a *Agent) handleIncomingStream(ctx context.Context, stream net.Conn) {
	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [4]byte
	n, err := io.ReadFull(stream, hdr[:])
	_ = stream.SetReadDeadline(time.Time{})
	if n == 0 && err != nil {
		_ = stream.Close()
		return
	}

	if n == 4 {
		switch string(hdr[:]) {
		case protocol.StreamMagicTerminal:
			a.mu.Lock()
			hook := a.termStreamHook
			a.mu.Unlock()
			if hook != nil {
				hook(ctx, stream)
				return
			}
			a.handleTerminalStream(ctx, stream)
			return
		case protocol.StreamMagicFileTransfer:
			a.mu.Lock()
			hook := a.fileStreamHook
			a.mu.Unlock()
			if hook != nil {
				hook(ctx, stream)
				return
			}
			a.handleFileTransferStream(ctx, stream)
			return
		case protocol.StreamMagicElevatedApp:
			a.mu.Lock()
			hook := a.appStreamHook
			a.mu.Unlock()
			if hook != nil {
				hook(ctx, stream)
				return
			}
			a.handleElevatedAppStream(ctx, stream)
			return
		case protocol.StreamMagicUAC:
			a.mu.Lock()
			hook := a.uacStreamHook
			a.mu.Unlock()
			if hook != nil {
				hook(ctx, stream)
				return
			}
			a.handleUACStream(ctx, stream)
			return
		}
	}

	a.mu.Lock()
	hasActiveSession := a.activeSession != nil
	a.mu.Unlock()
	if !hasActiveSession {
		_ = stream.Close()
		return
	}
	a.relay.SpliceLoopbackHTTP(&prefixConn{Conn: stream, buf: hdr[:n]})
}

func shouldUseSystemContextForUnattended(user, sessionState string) bool {
	if strings.TrimSpace(user) == "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(sessionState)) {
	case "locked", "no_user", "offline":
		return true
	default:
		return false
	}
}

func splitWindowsUser(account string) (domain, username string) {
	acct := strings.TrimSpace(account)
	if idx := strings.IndexAny(acct, `\/`); idx >= 0 {
		return strings.TrimSpace(acct[:idx]), strings.TrimSpace(acct[idx+1:])
	}
	if idx := strings.IndexByte(acct, '@'); idx > 0 {
		return strings.TrimSpace(acct[idx+1:]), strings.TrimSpace(acct[:idx])
	}
	return "", acct
}

func windowsUsersMatch(a, b string) bool {
	da, ua := splitWindowsUser(a)
	db, ub := splitWindowsUser(b)
	if ua == "" || ub == "" {
		return false
	}
	if !strings.EqualFold(ua, ub) {
		return false
	}
	if da != "" || db != "" {
		return strings.EqualFold(da, db)
	}
	return true
}

func isUserSessionAllowedForGrant(approvedByUser, activeUser, activeState string) bool {
	if strings.TrimSpace(approvedByUser) == "" {
		return false
	}
	state := strings.ToLower(strings.TrimSpace(activeState))
	user := strings.TrimSpace(activeUser)
	if state == "no_user" || user == "" {
		return true
	}
	if !windowsUsersMatch(approvedByUser, user) {
		return false
	}
	switch state {
	case "", "active", "locked", "disconnected":
		return true
	default:
		return false
	}
}

func (a *Agent) handleStartSession(ctx context.Context, reqID string, cmd protocol.StartSessionCommand) {
	startCtx, startCancel := context.WithCancel(ctx)
	a.mu.Lock()
	if a.unattendedPromptOpen || a.activeSession != nil || a.sessionStarting {
		a.mu.Unlock()
		startCancel()
		a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
			SessionID: cmd.SessionID,
			Reason:    "session_or_unattended_prompt_active",
		})
		return
	}
	myEpoch := a.killEpoch
	a.sessionStarting = true
	a.startCancel = startCancel
	a.mu.Unlock()
	slog.Debug("agent starting session", "session_id", cmd.SessionID, "mode", cmd.SessionMode)
	defer func() {
		startCancel()
		a.mu.Lock()
		a.sessionStarting = false
		if a.killEpoch == myEpoch {
			a.startCancel = nil
		}
		a.mu.Unlock()
	}()
	isCancelled := func() bool {
		a.mu.Lock()
		killed := a.killEpoch != myEpoch
		a.mu.Unlock()
		return killed || startCtx.Err() != nil
	}

	// Clamp session expiry to local policy maximum.
	if a.cfg.Policy.MaxSessionMinutes > 0 {
		maxExp := time.Now().UTC().Add(time.Duration(a.cfg.Policy.MaxSessionMinutes) * time.Minute)
		if cmd.ExpiresAt.IsZero() || cmd.ExpiresAt.After(maxExp) {
			cmd.ExpiresAt = maxExp
		}
	}

	// Binary Integrity Gate.
	if err := a.platform.VerifyTailRemote(a.cfg.TailRemote.BinPath, a.cfg.TailRemote.ExpectedSHA256, a.cfg.TailRemote.ExpectedSignerThumbprint); err != nil {
		slog.Debug("agent integrity gate failed", "session_id", cmd.SessionID, "error", err)
		a.sendEvent(protocol.MsgIntegrityViolation, reqID, protocol.IntegrityViolationEvent{
			Code:    "TAILREMOTE_INTEGRITY_FAILED",
			Details: err.Error(),
		})
		a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
			SessionID: cmd.SessionID,
			Reason:    "integrity_violation",
		})
		return
	}
	slog.Debug("agent integrity gate passed", "session_id", cmd.SessionID)

	type prepResult struct {
		token   string
		usedSys bool
		err     error
		stage   string
	}
	var prepCh chan prepResult
	unattended := cmd.SessionMode == protocol.SessionModeUnattended
	consoleUser, consoleState := a.platform.GetActiveConsoleUser()
	if unattended {
		if strings.TrimSpace(cmd.ApprovedByUser) == "" {
			slog.Warn("rejecting unattended session missing approved_by_user", "session_id", cmd.SessionID)
			a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
				SessionID: cmd.SessionID,
				Reason:    "missing_approving_user",
			})
			return
		}
		if !isUserSessionAllowedForGrant(cmd.ApprovedByUser, consoleUser, consoleState) {
			slog.Warn("rejecting unattended session because another user is signed into the console",
				"session_id", cmd.SessionID,
				"approved_by_user", cmd.ApprovedByUser,
				"active_user", consoleUser,
				"session_state", consoleState,
			)
			a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
				SessionID: cmd.SessionID,
				Reason:    "different_user_logged_in",
			})
			return
		}
	}
	if isCancelled() {
		a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
			SessionID: cmd.SessionID,
			Reason:    "emergency_kill",
		})
		return
	}
	useSystem := unattended && !cmd.DisallowSystemFallback && (shouldUseSystemContextForUnattended(consoleUser, consoleState) || cmd.AllowRemoteUACControl)

	consentTimeout := cmd.ConsentTimeoutSecs
	if consentTimeout <= 0 {
		consentTimeout = 45
	}

	if a.cfg.TailRemote.BinPath != "" {
		a.relay.SetExpectedTailRemotePath(a.cfg.TailRemote.BinPath)
		if fwErr := a.platform.EnsureTailRemoteFirewallBlock(a.cfg.TailRemote.BinPath); fwErr != nil {
			slog.Warn("failed ensuring TailRemote inbound firewall block rule", "bin_path", a.cfg.TailRemote.BinPath, "error", fwErr)
		}
	}
	if suErr := a.platform.DisableTailRemoteStartup(); suErr != nil {
		slog.Warn("failed disabling TailRemote launch at startup", "error", suErr)
	}

	if !unattended {
		granted, reason, err := a.platform.PromptAttendedConsent(cmd.TechnicianName, cmd.TicketRef, cmd.Reason, consentTimeout)
		slog.Debug("agent consent dialog finished", "session_id", cmd.SessionID, "granted", granted && err == nil, "reason", reason, "error", err)
		a.sendEvent(protocol.MsgConsentResult, reqID, protocol.ConsentResultEvent{
			SessionID: cmd.SessionID,
			Granted:   granted && err == nil,
			Reason:    reason,
		})
		if err != nil || !granted {
			return
		}
		// Only enable direct loopback and rotate TailRemote token after explicit user consent.
		prepCh = make(chan prepResult, 1)
		go func() {
			wantSys := cmd.AllowRemoteUACControl
			if err := a.tr.EnableDirectLoopbackAs(wantSys); err != nil {
				if wantSys {
					slog.Warn("attended SYSTEM UAC-control tailremote prep failed; falling back to user context",
						"session_id", cmd.SessionID,
						"console_user", consoleUser,
						"error", err,
					)
					wantSys = false
					err = a.tr.EnableDirectLoopbackAs(false)
				}
				if err != nil {
					prepCh <- prepResult{err: err, stage: "tailremote_direct_failed"}
					return
				}
			}
			tok, err := a.tr.RotateTokenAs(wantSys)
			if err != nil {
				prepCh <- prepResult{err: err, stage: "token_rotation_failed"}
				return
			}
			prepCh <- prepResult{token: tok, usedSys: wantSys}
		}()
	}

	var ephemeralTok string
	if prepCh != nil {
		prep := <-prepCh
		if prep.err != nil {
			slog.Debug("agent direct/token prep failed", "session_id", cmd.SessionID, "stage", prep.stage, "error", prep.err)
			a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
				SessionID: cmd.SessionID,
				Reason:    prep.stage,
			})
			return
		}
		ephemeralTok = prep.token
		useSystem = prep.usedSys
	} else {
		if err := a.tr.EnableDirectLoopbackAs(useSystem); err != nil {
			if !useSystem && !cmd.DisallowSystemFallback {
				slog.Warn("unattended user-context tailremote prep failed; retrying with console SYSTEM fallback",
					"session_id", cmd.SessionID,
					"console_user", consoleUser,
					"console_state", consoleState,
					"error", err,
				)
				useSystem = true
				err = a.tr.EnableDirectLoopbackAs(true)
			}
			if err != nil {
				slog.Debug("agent direct loopback failed", "session_id", cmd.SessionID, "system_context", useSystem, "error", err)
				a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
					SessionID: cmd.SessionID,
					Reason:    "tailremote_direct_failed",
				})
				return
			}
		}
		tok, err := a.tr.RotateTokenAs(useSystem)
		if err != nil {
			slog.Debug("agent rotate token failed", "session_id", cmd.SessionID, "system_context", useSystem, "error", err)
			a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
				SessionID: cmd.SessionID,
				Reason:    "token_rotation_failed",
			})
			return
		}
		ephemeralTok = tok
	}
	execCtx := "user"
	if useSystem {
		if unattended {
			execCtx = "system_console_fallback"
		} else {
			execCtx = "system_console_uac"
		}
	}
	slog.Info("agent launching tailremote",
		"session_id", cmd.SessionID,
		"mode", cmd.SessionMode,
		"context", execCtx,
		"console_user", consoleUser,
		"console_state", consoleState,
	)

	displayRef := cmd.TicketRef
	if displayRef == "" {
		displayRef = cmd.Reason
	}
	var bannerCh chan BannerHandle
	if user, _ := a.platform.GetActiveConsoleUser(); user != "" {
		bannerCh = make(chan BannerHandle, 1)
		go func() {
			b, _ := a.platform.ShowBanner(cmd.TechnicianName, displayRef, unattended)
			bannerCh <- b
		}()
	}

	rtcPort, err := a.tr.StartAs(useSystem)
	if err != nil {
		slog.Debug("agent tailremote start failed", "session_id", cmd.SessionID, "system_context", useSystem, "error", err)
		if bannerCh != nil {
			if b := <-bannerCh; b != nil {
				_ = b.Close()
			}
		}
		a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
			SessionID: cmd.SessionID,
			Reason:    "tailremote_start_failed",
		})
		return
	}
	slog.Debug("agent tailremote started", "session_id", cmd.SessionID, "initial_rtc_port", rtcPort, "context", execCtx)
	if a.cfg.TailRemote.BinPath != "" {
		if fwErr := a.platform.EnsureTailRemoteFirewallBlock(a.cfg.TailRemote.BinPath); fwErr != nil {
			slog.Warn("failed re-enforcing TailRemote inbound firewall block rule after launch", "bin_path", a.cfg.TailRemote.BinPath, "error", fwErr)
		}
	}

	if err := a.relay.StartUDPRelay(ctx, cmd.SessionID, cmd.RelayHMACKey, a.cfg.Console.UDPRelay, rtcPort); err != nil {
		slog.Debug("agent UDP relay start failed", "session_id", cmd.SessionID, "error", err)
		_ = a.tr.StopAs(useSystem)
		if bannerCh != nil {
			if b := <-bannerCh; b != nil {
				_ = b.Close()
			}
		}
		a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
			SessionID: cmd.SessionID,
			Reason:    "udp_relay_failed",
		})
		return
	}

	if isCancelled() {
		a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
			SessionID: cmd.SessionID,
			Reason:    "emergency_kill",
		})
		return
	}

	var banner BannerHandle
	if bannerCh != nil {
		banner = <-bannerCh
	}

	if isCancelled() {
		a.relay.StopUDPRelay()
		_ = a.tr.StopAs(useSystem)
		_ = a.platform.KillTailRemoteProcesses()
		if banner != nil {
			_ = banner.Close()
		}
		a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
			SessionID: cmd.SessionID,
			Reason:    "emergency_kill",
		})
		return
	}

	timerCtx, timerCancel := context.WithCancel(context.Background())
	sessState := &activeSessionState{
		id:             cmd.SessionID,
		mode:           cmd.SessionMode,
		approvedByUser: strings.TrimSpace(cmd.ApprovedByUser),
		runAsSystem:    useSystem,
		expiresAt:      cmd.ExpiresAt,
		banner:         banner,
		cancelTimer:    timerCancel,
	}

	a.mu.Lock()
	if a.killEpoch != myEpoch {
		a.mu.Unlock()
		timerCancel()
		a.relay.StopUDPRelay()
		_ = a.tr.StopAs(useSystem)
		_ = a.platform.KillTailRemoteProcesses()
		if banner != nil {
			_ = banner.Close()
		}
		a.sendEvent(protocol.MsgSessionStopped, reqID, protocol.SessionStoppedEvent{
			SessionID: cmd.SessionID,
			Reason:    "emergency_kill",
		})
		return
	}
	a.activeSession = sessState
	a.mu.Unlock()

	if db, ok := banner.(DisconnectableBanner); ok {
		if discCh := db.DisconnectRequested(); discCh != nil {
			select {
			case <-discCh:
				slog.Info("endpoint user clicked disconnect on session banner", "session_id", cmd.SessionID)
				a.stopActiveSession(cmd.SessionID, "user_disconnected")
				return
			default:
			}
			go func(sid string, stopCh <-chan struct{}, doneCh <-chan struct{}) {
				select {
				case <-doneCh:
					return
				case <-stopCh:
					slog.Info("endpoint user clicked disconnect on session banner", "session_id", sid)
					a.stopActiveSession(sid, "user_disconnected")
				}
			}(cmd.SessionID, discCh, timerCtx.Done())
		}
	}

	slog.Debug("agent sending SESSION_READY", "session_id", cmd.SessionID, "tailrtc_port", rtcPort)
	a.sendEvent(protocol.MsgSessionReady, reqID, protocol.SessionReadyEvent{
		SessionID:      cmd.SessionID,
		EphemeralToken: ephemeralTok,
		TailRTCPort:    rtcPort,
	})

	cb, hasConnBanner := banner.(ConnectionAwareBanner)
	lastConnected := a.relay.HasActiveViewer()
	if hasConnBanner {
		cb.SetConnected(lastConnected)
	}
	if lastConnected {
		go a.sendEvent(protocol.MsgSessionViewerState, "", protocol.SessionViewerStateEvent{
			SessionID:       cmd.SessionID,
			ViewerConnected: true,
		})
	}
	go func(sid string, doneCh <-chan struct{}) {
		t := time.NewTicker(350 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-doneCh:
				return
			case <-t.C:
				cur := a.relay.HasActiveViewer()
				if cur != lastConnected {
					lastConnected = cur
					if hasConnBanner {
						cb.SetConnected(cur)
					}
					go a.sendEvent(protocol.MsgSessionViewerState, "", protocol.SessionViewerStateEvent{
						SessionID:       sid,
						ViewerConnected: cur,
					})
				}
			}
		}
	}(cmd.SessionID, timerCtx.Done())

	if !cmd.ExpiresAt.IsZero() {
		go func() {
			wait := time.Until(cmd.ExpiresAt)
			if wait <= 0 {
				wait = time.Millisecond
			}
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-timerCtx.Done():
				return
			case <-t.C:
				a.stopActiveSession(cmd.SessionID, "session_expired")
			}
		}()
	}
}

func (a *Agent) stopActiveSession(sessionID, reason string) {
	a.stopActiveSessionWithOptions(sessionID, reason, true)
}

func (a *Agent) stopActiveSessionWithOptions(sessionID, reason string, closeElevatedApps bool) {
	a.mu.Lock()
	sess := a.activeSession
	if sess == nil || (sessionID != "" && sess.id != sessionID) {
		a.mu.Unlock()
		if sessionID == "" {
			a.cancelStagedUAC()
			a.killAllFileWorkers()
			a.relay.StopUDPRelay()
		}
		return
	}
	a.activeSession = nil
	a.lastSessionEndedAt = time.Now().UTC()
	a.mu.Unlock()

	if sess.cancelTimer != nil {
		sess.cancelTimer()
	}
	a.killAllTerminals()
	a.killAllFileWorkers()
	a.cancelStagedUAC()
	if closeElevatedApps {
		a.killAllElevatedApps()
	}
	a.relay.StopUDPRelay()
	_ = a.tr.StopAs(sess.runAsSystem)
	_, _ = a.tr.RotateTokenAs(sess.runAsSystem)
	_ = a.platform.KillTailRemoteProcesses()
	_ = a.platform.DisableTailRemoteStartup()
	if a.cfg.TailRemote.BinPath != "" {
		_ = a.platform.EnsureTailRemoteFirewallBlock(a.cfg.TailRemote.BinPath)
	}
	if sess.banner != nil {
		_ = sess.banner.Close()
	}

	a.sendEvent(protocol.MsgSessionStopped, "", protocol.SessionStoppedEvent{
		SessionID: sess.id,
		Reason:    reason,
	})
}

func (a *Agent) handleServerDisconnect(notifyUser bool) {
	a.mu.Lock()
	a.ctrlStream = nil
	hadActive := a.activeSession != nil
	promptCancel := a.pendingPromptCancel
	a.pendingPromptCancel = nil
	a.pendingGrantID = ""
	a.unattendedPromptOpen = false
	a.mu.Unlock()

	if promptCancel != nil {
		promptCancel()
	}
	a.killAllTerminals()
	a.killAllFileWorkers()
	a.killAllElevatedApps()
	a.cancelStagedUAC()

	if !hadActive {
		return
	}
	slog.Warn("console connection lost during active session; terminating session and closing banner")
	a.stopActiveSession("", "server_disconnected")
	if notifyUser {
		go func() {
			if err := a.platform.ShowDisconnectNotice("", "", ""); err != nil {
				slog.Warn("failed showing disconnect notice popup", "error", err)
			}
		}()
	}
}

// TerminateAttendedOnLockOrLogoff stops active attended sessions, managed terminals, elevated GUI apps, and staged UAC credentials when the Windows desktop locks or logs off.
func (a *Agent) TerminateAttendedOnLockOrLogoff() {
	a.killAllTerminals()
	a.killAllFileWorkers()
	a.killAllElevatedApps()
	a.cancelStagedUAC()
	a.mu.Lock()
	sess := a.activeSession
	a.mu.Unlock()
	if sess != nil && sess.mode == protocol.SessionModeAttended {
		a.stopActiveSession(sess.id, "session_locked_or_logged_off")
	}
}

func (a *Agent) checkUnattendedPreDisplayGateLocked() bool {
	if a.activeSession != nil || a.sessionStarting || a.unattendedPromptOpen {
		return false
	}
	if len(a.activeTerminals) > 0 || len(a.activeElevatedApps) > 0 {
		return false
	}
	if a.platform.IsTailRemoteRunning() || a.relay.HasActiveRelay() {
		return false
	}
	cooldown := time.Duration(a.cfg.Policy.UnattendedPostSessionCooldownSeconds) * time.Second
	if cooldown > 0 && !a.lastSessionEndedAt.IsZero() && time.Since(a.lastSessionEndedAt) < cooldown {
		return false
	}
	return true
}

func (a *Agent) handleRequestUnattendedApproval(ctx context.Context, reqID string, cmd protocol.RequestUnattendedApprovalCommand) {
	// Layer 1: Pre-Display Gate under state mutex.
	a.mu.Lock()
	if !a.checkUnattendedPreDisplayGateLocked() {
		a.mu.Unlock()
		a.sendEvent(protocol.MsgUnattendedApprovalResult, reqID, protocol.UnattendedApprovalResultEvent{
			GrantID: cmd.GrantID,
			Granted: false,
			Reason:  "active_session_or_cooldown",
		})
		return
	}
	promptCtx, promptCancel := context.WithCancel(ctx)
	a.unattendedPromptOpen = true
	a.pendingGrantID = cmd.GrantID
	a.pendingPromptCancel = promptCancel
	a.mu.Unlock()

	defer func() {
		promptCancel()
		a.mu.Lock()
		if a.pendingGrantID == cmd.GrantID {
			a.unattendedPromptOpen = false
			a.pendingGrantID = ""
			a.pendingPromptCancel = nil
		}
		a.mu.Unlock()
	}()

	// Layer 2: Live watchdog monitoring external tailremote.exe spawn while popup is open.
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-promptCtx.Done():
				return
			case <-ticker.C:
				a.mu.Lock()
				hasTools := len(a.activeTerminals) > 0 || len(a.activeElevatedApps) > 0
				a.mu.Unlock()
				if hasTools || a.platform.IsTailRemoteRunning() || a.relay.HasActiveRelay() {
					promptCancel()
					return
				}
			}
		}
	}()

	maxHours := cmd.MaxWindowHours
	if maxHours <= 0 || (a.cfg.Policy.MaxUserWindowHours > 0 && maxHours > a.cfg.Policy.MaxUserWindowHours) {
		maxHours = a.cfg.Policy.MaxUserWindowHours
	}
	timeoutSecs := cmd.TimeoutSeconds
	if timeoutSecs <= 0 {
		timeoutSecs = a.cfg.Policy.UnattendedApprovalTimeoutSeconds
	}

	var decision UnattendedUIDecision
	var err error
	if capPrompt, ok := a.platform.(contextAwareUnattendedPrompter); ok {
		decision, err = capPrompt.PromptUnattendedApprovalContext(
			promptCtx,
			cmd.TechnicianName,
			cmd.TicketRef,
			cmd.Reason,
			cmd.ProposedStart,
			cmd.ProposedEnd,
			maxHours,
			timeoutSecs,
			cmd.AllowUserUnlock,
		)
	} else {
		decision, err = a.platform.PromptUnattendedApproval(
			cmd.TechnicianName,
			cmd.TicketRef,
			cmd.Reason,
			cmd.ProposedStart,
			cmd.ProposedEnd,
			maxHours,
			timeoutSecs,
			cmd.AllowUserUnlock,
		)
	}
	defer func() {
		decision.UnlockPassword = ""
	}()

	// Layer 3: Atomic Confirm Gate under mutex before returning granted=true.
	a.mu.Lock()
	cancelled := promptCtx.Err() != nil
	stillSafe := a.activeSession == nil && !a.sessionStarting &&
		len(a.activeTerminals) == 0 && len(a.activeElevatedApps) == 0 &&
		!a.platform.IsTailRemoteRunning() && !a.relay.HasActiveRelay()
	cooldown := time.Duration(a.cfg.Policy.UnattendedPostSessionCooldownSeconds) * time.Second
	if cooldown > 0 && !a.lastSessionEndedAt.IsZero() && time.Since(a.lastSessionEndedAt) < cooldown {
		stillSafe = false
	}
	a.mu.Unlock()

	if err != nil || !decision.Granted || cancelled || !stillSafe {
		decision.UnlockPassword = ""
		reason := decision.Reason
		if cancelled || !stillSafe {
			reason = "active_session_or_cancelled"
		}
		a.sendEvent(protocol.MsgUnattendedApprovalResult, reqID, protocol.UnattendedApprovalResultEvent{
			GrantID:        cmd.GrantID,
			Granted:        false,
			ApprovedByUser: decision.ApprovedByUser,
			Reason:         reason,
		})
		return
	}

	consoleUser, _ := a.platform.GetActiveConsoleUser()
	approvedBy := strings.TrimSpace(consoleUser)
	if approvedBy == "" {
		decision.UnlockPassword = ""
		a.sendEvent(protocol.MsgUnattendedApprovalResult, reqID, protocol.UnattendedApprovalResultEvent{
			GrantID: cmd.GrantID,
			Granted: false,
			Reason:  "missing_approving_user",
		})
		return
	}

	appStart := decision.ApprovedStart.UTC()
	appEnd := decision.ApprovedEnd.UTC()
	maxDur := time.Duration(maxHours) * time.Hour
	if !appEnd.After(appStart) || appEnd.Sub(appStart) > maxDur {
		decision.UnlockPassword = ""
		a.sendEvent(protocol.MsgUnattendedApprovalResult, reqID, protocol.UnattendedApprovalResultEvent{
			GrantID:        cmd.GrantID,
			Granted:        false,
			ApprovedByUser: approvedBy,
			Reason:         "invalid_window_bounds",
		})
		return
	}

	a.sendEvent(protocol.MsgUnattendedApprovalResult, reqID, protocol.UnattendedApprovalResultEvent{
		GrantID:        cmd.GrantID,
		Granted:        true,
		ApprovedByUser: approvedBy,
		ApprovedStart:  &appStart,
		ApprovedEnd:    &appEnd,
		UserAdjusted:   decision.UserAdjusted,
		UnlockPassword: decision.UnlockPassword,
		Reason:         decision.Reason,
	})
	decision.UnlockPassword = ""
}

func (a *Agent) cancelUnattendedApproval(grantID string) {
	a.mu.Lock()
	cancel := a.pendingPromptCancel
	matches := grantID == "" || a.pendingGrantID == grantID
	a.mu.Unlock()
	if matches && cancel != nil {
		cancel()
	}
}

func detectLANIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP.IsLoopback() {
			continue
		}
		if v4 := ipNet.IP.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ""
}
