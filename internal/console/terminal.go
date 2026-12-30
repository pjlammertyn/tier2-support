package console

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"tier2-support/internal/config"
	"tier2-support/internal/protocol"
)

const terminalIdleTimeout = 5 * time.Minute

var terminalSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(-(?:password|pass|token|secret|apikey|key)\s+)(\S+|'[^']*'|"[^"]*")`),
	regexp.MustCompile(`(?i)(\b(?:password|passwd|pwd|secret|token|api_key|apikey)\s*[=:]\s*)(\S+|'[^']*'|"[^"]*")`),
	regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)(\S+)`),
	regexp.MustCompile(`(?i)(\bbearer\s+)([A-Za-z0-9._\-]{12,})`),
	regexp.MustCompile(`(?i)(convertto-securestring\s+)(\S+|'[^']*'|"[^"]*")`),
	regexp.MustCompile(`(?i)(\bnet\s+user\s+\S+\s+)(\S+)`),
}

// RedactTerminalCommand scrubs inline passwords/tokens from logged shell commands and bounds length.
func RedactTerminalCommand(cmd string) string {
	out := strings.TrimSpace(cmd)
	for _, re := range terminalSecretPatterns {
		out = re.ReplaceAllString(out, `$1[REDACTED]`)
	}
	if utf8.RuneCountInString(out) > 512 {
		runes := []rune(out)
		out = string(runes[:512]) + "…[truncated]"
	}
	return out
}

type commandLineBuffer struct {
	buf      []rune
	inEscape bool
	lastCR   bool
}

func (b *commandLineBuffer) Feed(chunk string) []string {
	var cmds []string
	for _, r := range chunk {
		if b.inEscape {
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '~' {
				b.inEscape = false
			}
			continue
		}
		if r == 0x1b { // ESC starts ANSI sequence
			b.inEscape = true
			continue
		}
		switch r {
		case '\r':
			b.lastCR = true
			line := strings.TrimSpace(string(b.buf))
			b.buf = b.buf[:0]
			if line != "" {
				cmds = append(cmds, line)
			}
		case '\n':
			if b.lastCR {
				b.lastCR = false
				continue
			}
			line := strings.TrimSpace(string(b.buf))
			b.buf = b.buf[:0]
			if line != "" {
				cmds = append(cmds, line)
			}
		case 0x7f, '\b':
			b.lastCR = false
			if len(b.buf) > 0 {
				b.buf = b.buf[:len(b.buf)-1]
			}
		case 0x03, 0x15: // Ctrl+C / Ctrl+U clears pending line
			b.lastCR = false
			b.buf = b.buf[:0]
		default:
			b.lastCR = false
			if r >= 0x20 || r == '\t' {
				if len(b.buf) < 4096 {
					b.buf = append(b.buf, r)
				}
			}
		}
	}
	return cmds
}

type terminalSession struct {
	ID              string
	MachineID       string
	Hostname        string
	SessionID       string
	ActorID         string
	ActorRole       string
	Privilege       string
	Shell           string
	TicketRef       string
	Reason          string
	PAMProvider     string
	PAMAccount      string
	StartedAt       time.Time
	ExpiresAt       time.Time
	mu              sync.Mutex
	attached        bool
	closed          bool
	cancelFunc      context.CancelFunc
	pamLease        *PAMLease
	unattachedTimer *time.Timer
}

func (ts *terminalSession) takePAMCredentials() *protocol.PAMCredentials {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.pamLease == nil || ts.pamLease.Cred == nil {
		return nil
	}
	cp := *ts.pamLease.Cred
	ts.pamLease.Scrub()
	return &cp
}

func (ts *terminalSession) replacePAMLease(next *PAMLease) {
	ts.mu.Lock()
	old := ts.pamLease
	ts.pamLease = next
	if next != nil {
		ts.PAMProvider = next.Source
		ts.PAMAccount = next.Account
	}
	ts.mu.Unlock()
	if old != nil {
		old.Release()
	}
}

func (ts *terminalSession) releasePAMLease() {
	ts.mu.Lock()
	lease := ts.pamLease
	ts.pamLease = nil
	if ts.unattachedTimer != nil {
		ts.unattachedTimer.Stop()
		ts.unattachedTimer = nil
	}
	ts.mu.Unlock()
	if lease != nil {
		lease.Release()
	}
}

// TerminalManager tracks active and pending managed terminal sessions across the fleet.
type TerminalManager struct {
	store *Store
	hub   *Hub

	mu       sync.RWMutex
	sessions map[string]*terminalSession
}

// NewTerminalManager creates a TerminalManager backed by SQLite auditing and the agent Hub.
func NewTerminalManager(store *Store, hub *Hub) *TerminalManager {
	return &TerminalManager{
		store:    store,
		hub:      hub,
		sessions: make(map[string]*terminalSession),
	}
}

func (tm *TerminalManager) register(ts *terminalSession) {
	tm.mu.Lock()
	tm.sessions[ts.ID] = ts
	tm.mu.Unlock()

	if !ts.ExpiresAt.IsZero() {
		wait := time.Until(ts.ExpiresAt)
		if wait < time.Second {
			wait = time.Second
		}
		ts.mu.Lock()
		ts.unattachedTimer = time.AfterFunc(wait, func() {
			ts.mu.Lock()
			attached := ts.attached
			ts.mu.Unlock()
			if !attached {
				tm.remove(ts.ID)
				ts.releasePAMLease()
			}
		})
		ts.mu.Unlock()
	}
}

func (tm *TerminalManager) get(id string) (*terminalSession, bool) {
	tm.mu.RLock()
	ts, ok := tm.sessions[id]
	tm.mu.RUnlock()
	return ts, ok
}

func (tm *TerminalManager) remove(id string) {
	tm.mu.Lock()
	ts, ok := tm.sessions[id]
	delete(tm.sessions, id)
	tm.mu.Unlock()
	if ok && ts != nil {
		ts.mu.Lock()
		attached := ts.attached
		if ts.unattachedTimer != nil {
			ts.unattachedTimer.Stop()
			ts.unattachedTimer = nil
		}
		ts.mu.Unlock()
		if !attached {
			ts.releasePAMLease()
		}
	}
}

// CloseForSession terminates all active or unattached terminal sessions belonging to operator session sessID.
func (tm *TerminalManager) CloseForSession(sessID, reason string) int {
	if tm == nil || strings.TrimSpace(sessID) == "" {
		return 0
	}
	tm.mu.Lock()
	var victims []*terminalSession
	for id, ts := range tm.sessions {
		if ts.SessionID == sessID {
			victims = append(victims, ts)
			ts.mu.Lock()
			attached := ts.attached
			ts.mu.Unlock()
			if !attached {
				delete(tm.sessions, id)
			}
		}
	}
	tm.mu.Unlock()
	for _, ts := range victims {
		ts.stop(reason)
	}
	return len(victims)
}

// CloseForMachine terminates all active terminal sessions targeting machineID.
func (tm *TerminalManager) CloseForMachine(machineID, reason string) int {
	tm.mu.Lock()
	var victims []*terminalSession
	for id, ts := range tm.sessions {
		if ts.MachineID == machineID {
			victims = append(victims, ts)
			ts.mu.Lock()
			attached := ts.attached
			ts.mu.Unlock()
			if !attached {
				delete(tm.sessions, id)
			}
		}
	}
	tm.mu.Unlock()
	for _, ts := range victims {
		ts.stop(reason)
	}
	return len(victims)
}

// CloseAll terminates every active terminal session console-wide (used by Emergency Kill-Switch).
func (tm *TerminalManager) CloseAll(reason string) int {
	tm.mu.Lock()
	victims := make([]*terminalSession, 0, len(tm.sessions))
	for id, ts := range tm.sessions {
		victims = append(victims, ts)
		ts.mu.Lock()
		attached := ts.attached
		ts.mu.Unlock()
		if !attached {
			delete(tm.sessions, id)
		}
	}
	tm.mu.Unlock()
	for _, ts := range victims {
		ts.stop(reason)
	}
	return len(victims)
}

func (ts *terminalSession) stop(_ string) {
	ts.mu.Lock()
	ts.closed = true
	attached := ts.attached
	cancel := ts.cancelFunc
	ts.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if !attached {
		ts.releasePAMLease()
	}
}

func (s *Server) handleStartTerminal(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	machineID := r.PathValue("id")

	var req struct {
		Privilege   string `json:"privilege"` // "user" | "elevated"
		Shell       string `json:"shell"`     // "powershell" | "cmd"
		TicketRef   string `json:"ticket_ref"`
		Reason      string `json:"reason"`
		TOTPCode    string `json:"totp_code"`
		PAMDomain   string `json:"pam_domain"`
		PAMUsername string `json:"pam_username"`
		PAMPassword string `json:"pam_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "ERR_BAD_REQUEST", "invalid JSON")
		return
	}

	priv := strings.TrimSpace(strings.ToLower(req.Privilege))
	if priv == "" {
		priv = protocol.TerminalPrivilegeUser
	}
	if priv != protocol.TerminalPrivilegeUser && priv != protocol.TerminalPrivilegeElevated {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_PRIVILEGE", "privilege must be user or elevated")
		return
	}

	shell := strings.TrimSpace(strings.ToLower(req.Shell))
	if shell == "" {
		shell = protocol.TerminalShellPowerShell
	}
	if shell != protocol.TerminalShellPowerShell && shell != protocol.TerminalShellCMD {
		writeJSONError(w, http.StatusBadRequest, "ERR_INVALID_SHELL", "shell must be powershell or cmd")
		return
	}

	m, err := s.store.GetMachine(r.Context(), machineID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "machine not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed loading device")
		return
	}
	if m.ApprovalStatus != "approved" {
		writeJSONError(w, http.StatusForbidden, "ERR_DEVICE_NOT_APPROVED", "device is not approved for terminal access")
		return
	}
	pol, err := s.store.GetEffectivePolicy(r.Context(), m.GroupName)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed loading effective policy")
		return
	}
	if !pol.AllowTerminal {
		writeJSONError(w, http.StatusForbidden, "ERR_TERMINAL_DISABLED", "managed terminal access is disabled by policy")
		return
	}
	if _, hasActive, err := s.activeSupportSessionForMachine(r.Context(), m.ID, id.Subject); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed checking active support session")
		return
	} else if !hasActive {
		writeJSONError(w, http.StatusConflict, protocol.ErrCodeActiveSupportSessionRequired, "an active consented support session owned by you is required for terminal access")
		return
	}
	var justOK bool
	req.TicketRef, req.Reason, justOK = s.resolveOperationJustification(w, r, pol, m.ID, req.TicketRef, req.Reason, "either ticket_ref or reason is required")
	if !justOK {
		return
	}

	if priv == protocol.TerminalPrivilegeElevated {
		if id.Role != RoleAdmin {
			writeJSONError(w, http.StatusForbidden, "ERR_ELEVATION_REQUIRES_ADMIN", "elevated terminal access requires the admin role")
			return
		}
		if !pol.AllowElevatedTerminal {
			writeJSONError(w, http.StatusForbidden, "ERR_ELEVATED_TERMINAL_DISABLED", "elevated terminal access is disabled by policy")
			return
		}
		if status, code, msg, ok := s.verifyStepUpTOTP(r.Context(), id, req.TOTPCode); !ok {
			if code == "ERR_INVALID_TOTP" {
				_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "TERMINAL_STEPUP_FAILED", m.ID, req.TicketRef, map[string]string{
					"hostname":  m.Hostname,
					"privilege": priv,
				})
			}
			writeJSONError(w, status, code, msg)
			return
		}
	}

	if !s.hub.IsConnected(machineID) {
		req.PAMPassword = ""
		writeJSONError(w, http.StatusConflict, "ERR_AGENT_OFFLINE", "endpoint agent is offline")
		return
	}

	var pamLease *PAMLease
	var pamProvider, pamAccount string
	if priv == protocol.TerminalPrivilegeElevated && s.pam != nil {
		lease, pamErr := s.pam.Acquire(r.Context(), PAMAcquireInput{
			SessionID: id.SessionID,
			Subject:   id.Subject,
			Domain:    req.PAMDomain,
			Username:  req.PAMUsername,
			Password:  req.PAMPassword,
		})
		req.PAMPassword = ""
		if pamErr != nil {
			switch {
			case errors.Is(pamErr, ErrPAMCredentialsRequired):
				writeJSONError(w, http.StatusForbidden, protocol.ErrCodePAMCredentialsRequired, pamErr.Error())
			case errors.Is(pamErr, ErrPAMInvalidTarget):
				writeJSONError(w, http.StatusBadRequest, "ERR_PAM_INVALID_TARGET", pamErr.Error())
			default:
				slog.Warn("PAM credential acquisition failed for elevated terminal", "machine_id", m.ID, "actor", id.Subject, "error", pamErr)
				writeJSONError(w, http.StatusBadGateway, "ERR_PAM_UNAVAILABLE", pamErr.Error())
			}
			return
		}
		pamLease = lease
		pamProvider = lease.Source
		pamAccount = lease.Account
	} else {
		req.PAMPassword = ""
	}

	maxMins := pol.MaxTerminalMinutes
	if maxMins <= 0 {
		maxMins = 15
	}
	now := time.Now().UTC()
	ts := &terminalSession{
		ID:          protocol.NewUUID(),
		MachineID:   m.ID,
		Hostname:    m.Hostname,
		SessionID:   id.SessionID,
		ActorID:     id.Subject,
		ActorRole:   id.Role,
		Privilege:   priv,
		Shell:       shell,
		TicketRef:   req.TicketRef,
		Reason:      req.Reason,
		PAMProvider: pamProvider,
		PAMAccount:  pamAccount,
		pamLease:    pamLease,
		StartedAt:   now,
		ExpiresAt:   now.Add(time.Duration(maxMins) * time.Minute),
	}
	s.terminals.register(ts)

	auditMeta := map[string]any{
		"terminal_id": ts.ID,
		"hostname":    m.Hostname,
		"privilege":   ts.Privilege,
		"shell":       ts.Shell,
		"reason":      ts.Reason,
		"expires_at":  ts.ExpiresAt,
		"client_ip":   clientIPFromRequest(r),
	}
	if ts.PAMProvider != "" {
		auditMeta["pam_provider"] = ts.PAMProvider
		auditMeta["pam_account"] = ts.PAMAccount
	}
	_, _ = s.store.AppendAudit(r.Context(), id.Subject, id.Role, "TERMINAL_SESSION_STARTED", m.ID, req.TicketRef, auditMeta)

	writeJSON(w, http.StatusCreated, map[string]any{
		"terminal_id":  ts.ID,
		"machine_id":   ts.MachineID,
		"privilege":    ts.Privilege,
		"shell":        ts.Shell,
		"pam_provider": ts.PAMProvider,
		"pam_account":  ts.PAMAccount,
		"ws_path":      fmt.Sprintf("/api/terminal/%s/ws", ts.ID),
		"expires_at":   ts.ExpiresAt,
	})
}

func (s *Server) handleStopTerminal(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	termID := r.PathValue("terminal_id")
	ts, ok := s.terminals.get(termID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "terminal session not found")
		return
	}
	if id.Role != RoleAdmin && ts.ActorID != id.Subject {
		writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "only the owner or an admin can terminate this shell")
		return
	}
	ts.stop("stopped_by_operator")
	writeJSON(w, http.StatusOK, map[string]any{"stopped": true, "terminal_id": termID})
}

func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFromContext(r.Context())
	termID := r.PathValue("terminal_id")
	ts, ok := s.terminals.get(termID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "ERR_NOT_FOUND", "terminal session not found")
		return
	}
	if ts.ActorID != id.Subject || ts.SessionID != id.SessionID {
		writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "terminal WebSocket is bound to its creating operator session")
		return
	}
	if time.Now().UTC().After(ts.ExpiresAt) {
		s.terminals.remove(termID)
		writeJSONError(w, http.StatusGone, "ERR_EXPIRED", "terminal session authorization expired")
		return
	}

	ts.mu.Lock()
	if ts.attached || ts.closed {
		ts.mu.Unlock()
		writeJSONError(w, http.StatusConflict, "ERR_ALREADY_ATTACHED", "terminal session already attached or closed")
		return
	}
	ts.attached = true
	if ts.unattachedTimer != nil {
		ts.unattachedTimer.Stop()
		ts.unattachedTimer = nil
	}
	ts.mu.Unlock()
	defer func() {
		ts.releasePAMLease()
		s.terminals.remove(termID)
	}()

	stream, err := s.hub.OpenSubStream(ts.MachineID, protocol.StreamMagicTerminal)
	if err != nil {
		slog.Warn("terminal OpenSubStream failed", "terminal_id", termID, "machine_id", ts.MachineID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", fmt.Sprintf("failed opening agent terminal stream: %v", err))
		return
	}
	var streamMu sync.Mutex
	closeActiveStream := func() {
		streamMu.Lock()
		cur := stream
		streamMu.Unlock()
		if cur != nil {
			_ = cur.Close()
		}
	}
	defer closeActiveStream()

	var acceptOpts *websocket.AcceptOptions
	s.hub.mu.RLock()
	if len(s.hub.originPatterns) > 0 {
		acceptOpts = &websocket.AcceptOptions{OriginPatterns: append([]string(nil), s.hub.originPatterns...)}
	}
	s.hub.mu.RUnlock()

	wsConn, err := websocket.Accept(w, r, acceptOpts)
	if err != nil {
		slog.Warn("terminal WebSocket accept failed", "terminal_id", termID, "machine_id", ts.MachineID, "origin", r.Header.Get("Origin"), "error", err)
		return
	}
	defer func() { _ = wsConn.CloseNow() }()

	termCtx, cancel := context.WithDeadline(r.Context(), ts.ExpiresAt)
	defer cancel()
	ts.mu.Lock()
	if ts.closed {
		ts.mu.Unlock()
		cancel()
		return
	}
	ts.cancelFunc = cancel
	ts.mu.Unlock()

	go func() {
		<-termCtx.Done()
		closeActiveStream()
	}()

	sendTermOpen := func(dst net.Conn, creds *protocol.PAMCredentials) error {
		defer func() {
			if creds != nil {
				creds.Password = ""
			}
		}()
		openEnv, mErr := protocol.NewEnvelope(protocol.MsgTermOpen, termID, protocol.TerminalOpenRequest{
			TerminalID:  ts.ID,
			Privilege:   ts.Privilege,
			Shell:       ts.Shell,
			Cols:        120,
			Rows:        32,
			TicketRef:   ts.TicketRef,
			Actor:       ts.ActorID,
			ExpiresAt:   ts.ExpiresAt,
			Credentials: creds,
		})
		if mErr != nil {
			return mErr
		}
		return protocol.WriteFrame(dst, openEnv)
	}

	if wErr := sendTermOpen(stream, ts.takePAMCredentials()); wErr != nil {
		slog.Warn("terminal failed writing TERM_OPEN to agent", "terminal_id", termID, "machine_id", ts.MachineID, "error", wErr)
		_ = wsConn.Close(websocket.StatusInternalError, "failed sending TERM_OPEN")
		return
	}
	slog.Info("terminal WebSocket attached", "terminal_id", termID, "machine_id", ts.MachineID, "privilege", ts.Privilege, "shell", ts.Shell, "actor", ts.ActorID, "pam_provider", ts.PAMProvider)

	var streamWriteMu sync.Mutex
	var wsWriteMu sync.Mutex
	writeWS := func(payload map[string]any) {
		raw, mErr := json.Marshal(payload)
		if mErr != nil {
			return
		}
		wsWriteMu.Lock()
		ctx, c := context.WithTimeout(context.Background(), 2*time.Second)
		_ = wsConn.Write(ctx, websocket.MessageText, raw)
		c()
		wsWriteMu.Unlock()
	}

	endReason := "closed"
	var reasonMu sync.Mutex
	setReason := func(rsn string) {
		reasonMu.Lock()
		if endReason == "closed" && rsn != "" {
			endReason = rsn
		}
		reasonMu.Unlock()
	}

	// Read initial agent response so OpenBao can perform a single AD-replication retry on ERR_PAM_INVALID_CREDENTIALS.
	firstEnv, firstErr := protocol.ReadFrame(stream)
	if firstErr == nil && firstEnv.Type == protocol.MsgTermError {
		var ef protocol.TerminalErrorFrame
		if firstEnv.DecodePayload(&ef) == nil &&
			ef.Code == protocol.ErrCodePAMInvalidCredentials &&
			ts.PAMProvider == config.PAMProviderOpenBao &&
			s.pam != nil && s.pam.CanRetryAuthFailure() {
			slog.Warn("OpenBao terminal logon failed; retrying once after brief AD replication backoff", "terminal_id", termID, "machine_id", ts.MachineID)
			_ = stream.Close()
			select {
			case <-termCtx.Done():
				return
			case <-time.After(1500 * time.Millisecond):
			}
			freshLease, rErr := s.pam.Acquire(termCtx, PAMAcquireInput{
				SessionID: ts.SessionID,
				Subject:   ts.ActorID,
			})
			if rErr == nil {
				ts.replacePAMLease(freshLease)
				retryStream, sErr := s.hub.OpenSubStream(ts.MachineID, protocol.StreamMagicTerminal)
				if sErr == nil {
					streamMu.Lock()
					stream = retryStream
					streamMu.Unlock()
					if wErr := sendTermOpen(retryStream, ts.takePAMCredentials()); wErr == nil {
						firstEnv, firstErr = protocol.ReadFrame(retryStream)
					} else {
						firstErr = wErr
					}
				} else {
					firstErr = sErr
				}
			}
		}
	}

	handleAgentFrame := func(env protocol.Envelope) bool {
		switch env.Type {
		case protocol.MsgTermReady:
			var ev protocol.TerminalReadyEvent
			if env.DecodePayload(&ev) == nil {
				writeWS(map[string]any{
					"type":      "ready",
					"privilege": ev.Privilege,
					"shell":     ev.Shell,
					"username":  ev.Username,
					"pid":       ev.PID,
					"conpty":    ev.ConPTY,
				})
			}
		case protocol.MsgTermOutput:
			var df protocol.TerminalDataFrame
			if env.DecodePayload(&df) == nil {
				raw, decErr := base64.StdEncoding.DecodeString(df.Data)
				if decErr == nil && len(raw) > 0 {
					writeWS(map[string]any{
						"type": "output",
						"data": string(raw),
					})
				}
			}
		case protocol.MsgTermError:
			var ef protocol.TerminalErrorFrame
			if env.DecodePayload(&ef) == nil {
				setReason(ef.Code)
				if ts.PAMProvider == config.PAMProviderManual && s.pam != nil &&
					(ef.Code == protocol.ErrCodePAMInvalidCredentials || ef.Code == protocol.ErrCodePAMAccountLocked) {
					s.pam.ClearSessionCache(ts.SessionID)
				}
				writeWS(map[string]any{
					"type":    "error",
					"code":    ef.Code,
					"message": ef.Message,
				})
			}
			cancel()
			return false
		case protocol.MsgTermClose:
			var cf protocol.TerminalCloseFrame
			if env.DecodePayload(&cf) == nil {
				setReason(cf.Reason)
				writeWS(map[string]any{
					"type":      "close",
					"reason":    cf.Reason,
					"exit_code": cf.ExitCode,
				})
			}
			cancel()
			return false
		}
		return true
	}

	var cmdCount int
	if firstErr == nil && handleAgentFrame(firstEnv) {
		idleCh := make(chan struct{}, 16)
		touchIdle := func() {
			select {
			case idleCh <- struct{}{}:
			default:
			}
		}

		// Idle + hard-TTL supervisor goroutine.
		go func() {
			idleTimer := time.NewTimer(terminalIdleTimeout)
			defer idleTimer.Stop()
			for {
				select {
				case <-termCtx.Done():
					if errors.Is(termCtx.Err(), context.DeadlineExceeded) {
						setReason("max_ttl_exceeded")
					}
					closeActiveStream()
					return
				case <-idleCh:
					if !idleTimer.Stop() {
						select {
						case <-idleTimer.C:
						default:
						}
					}
					idleTimer.Reset(terminalIdleTimeout)
				case <-idleTimer.C:
					setReason("idle_timeout")
					cancel()
					return
				}
			}
		}()

		var wg sync.WaitGroup
		wg.Add(2)

		// Browser WebSocket -> Agent T2TR stream (plus redacted per-command auditing).
		go func() {
			defer wg.Done()
			var lineBuf commandLineBuffer
			for {
				_, data, rErr := wsConn.Read(termCtx)
				if rErr != nil {
					cancel()
					return
				}
				touchIdle()
				var msg struct {
					Type string `json:"type"`
					Data string `json:"data"`
					Cols int    `json:"cols"`
					Rows int    `json:"rows"`
				}
				if json.Unmarshal(data, &msg) != nil {
					continue
				}
				switch msg.Type {
				case "input":
					if msg.Data == "" {
						continue
					}
					for _, line := range lineBuf.Feed(msg.Data) {
						cmdCount++
						redacted := RedactTerminalCommand(line)
						sum := sha256.Sum256([]byte(line))
						_, _ = s.store.AppendAudit(context.Background(), ts.ActorID, ts.ActorRole, "TERMINAL_COMMAND_EXECUTED", ts.MachineID, ts.TicketRef, map[string]any{
							"terminal_id": ts.ID,
							"hostname":    ts.Hostname,
							"privilege":   ts.Privilege,
							"shell":       ts.Shell,
							"command":     redacted,
							"cmd_sha256":  hex.EncodeToString(sum[:]),
						})
					}
					env, _ := protocol.NewEnvelope(protocol.MsgTermInput, "", protocol.TerminalDataFrame{
						Data: base64.StdEncoding.EncodeToString([]byte(msg.Data)),
					})
					streamWriteMu.Lock()
					wErr := protocol.WriteFrame(stream, env)
					streamWriteMu.Unlock()
					if wErr != nil {
						cancel()
						return
					}
				case "resize":
					env, _ := protocol.NewEnvelope(protocol.MsgTermResize, "", protocol.TerminalResizeFrame{
						Cols: msg.Cols,
						Rows: msg.Rows,
					})
					streamWriteMu.Lock()
					_ = protocol.WriteFrame(stream, env)
					streamWriteMu.Unlock()
				case "stop":
					setReason("operator_stopped")
					env, _ := protocol.NewEnvelope(protocol.MsgTermClose, "", protocol.TerminalCloseFrame{Reason: "operator_stopped"})
					streamWriteMu.Lock()
					_ = protocol.WriteFrame(stream, env)
					streamWriteMu.Unlock()
					writeWS(map[string]any{
						"type":   "close",
						"reason": "operator_stopped",
					})
					cancel()
					return
				}
			}
		}()

		// Agent T2TR stream -> Browser WebSocket.
		go func() {
			defer wg.Done()
			for {
				env, rErr := protocol.ReadFrame(stream)
				if rErr != nil {
					cancel()
					return
				}
				touchIdle()
				if !handleAgentFrame(env) {
					return
				}
			}
		}()

		wg.Wait()
	}

	_ = wsConn.Close(websocket.StatusNormalClosure, "terminal closed")
	slog.Info("terminal session closed", "terminal_id", termID, "machine_id", ts.MachineID, "reason", endReason, "commands", cmdCount)

	endMeta := map[string]any{
		"terminal_id":   ts.ID,
		"hostname":      ts.Hostname,
		"privilege":     ts.Privilege,
		"shell":         ts.Shell,
		"reason":        endReason,
		"command_count": cmdCount,
		"duration_sec":  int(time.Since(ts.StartedAt).Seconds()),
	}
	if ts.PAMProvider != "" {
		endMeta["pam_provider"] = ts.PAMProvider
		endMeta["pam_account"] = ts.PAMAccount
	}
	_, _ = s.store.AppendAudit(context.Background(), ts.ActorID, ts.ActorRole, "TERMINAL_SESSION_ENDED", ts.MachineID, ts.TicketRef, endMeta)
}

func clientIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// cleanBaseFilename strips any directory traversal components while normalizing Windows/POSIX slashes.
func cleanBaseFilename(name string) string {
	name = strings.ReplaceAll(strings.TrimSpace(name), `\`, "/")
	base := filepath.Base(name)
	if base == "." || base == "/" || base == ".." {
		return ""
	}
	return base
}
