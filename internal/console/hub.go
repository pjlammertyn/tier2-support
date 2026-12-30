package console

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"tier2-support/internal/protocol"
)

type agentConn struct {
	machineID string
	hostname  string
	mux       *yamux.Session
	ctrl      net.Conn
	writeMu   sync.Mutex
}

type uiClient struct {
	id            string
	userSessionID string
	role          string
	expiresAt     time.Time
	conn          *websocket.Conn
	send          chan []byte
}

// UIEvent is streamed over /ws/ui to authenticated Console browsers.
type UIEvent struct {
	Type    string `json:"type"`
	Payload any    `json:"payload"`
}

// Hub manages connected mTLS+yamux endpoint agents and role-filtered UI WebSocket subscribers.
type Hub struct {
	store      *Store
	relay      *Relay
	unattended *UnattendedManager
	releases   *ReleaseManager
	branding   *BrandingManager
	logs       *LogBroker

	mu             sync.RWMutex
	agents         map[string]*agentConn
	uiClients      map[string]*uiClient
	originPatterns []string
}

// NewHub builds the central agent & UI websocket hub.
func NewHub(store *Store, relay *Relay) *Hub {
	h := &Hub{
		store:     store,
		relay:     relay,
		logs:      NewLogBroker(defaultLogBufferCapacity),
		agents:    make(map[string]*agentConn),
		uiClients: make(map[string]*uiClient),
	}
	h.logs.SetOnEntry(func(rec LogRecord) {
		h.BroadcastUI("LOG_ENTRY", rec)
	})
	if relay != nil {
		relay.SetStreamOpener(h)
		relay.SetViewerStateHandler(func(sessionID string, connected bool) {
			h.SetSessionViewerConnected(context.Background(), sessionID, "", connected)
		})
	}
	return h
}

// SetSessionViewerConnected persists viewer_connected on an active session and notifies UI clients when it changes.
func (h *Hub) SetSessionViewerConnected(ctx context.Context, sessionID, machineID string, connected bool) {
	if h == nil || h.store == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	val := 0
	if connected {
		val = 1
	}
	query := "UPDATE sessions SET viewer_connected = ? WHERE id = ? AND status = 'active' AND viewer_connected != ?"
	args := []any{val, sessionID, val}
	if strings.TrimSpace(machineID) != "" {
		query += " AND machine_id = ?"
		args = append(args, machineID)
	}
	res, err := h.store.db.ExecContext(ctx, query, args...)
	if err != nil {
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		h.broadcastSessionByID(ctx, sessionID)
	}
}

// SetLogBroker replaces the Hub's LogBroker and hooks real-time UI WebSocket broadcasting onto it.
func (h *Hub) SetLogBroker(b *LogBroker) {
	if b == nil {
		return
	}
	b.SetOnEntry(func(rec LogRecord) {
		h.BroadcastUI("LOG_ENTRY", rec)
	})
	h.mu.Lock()
	h.logs = b
	h.mu.Unlock()
}

// LogBroker returns the Hub's active LogBroker.
func (h *Hub) LogBroker() *LogBroker {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.logs
}

// SetManagers wires UnattendedManager and ReleaseManager callbacks after construction.
func (h *Hub) SetManagers(unattended *UnattendedManager, releases *ReleaseManager) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.unattended = unattended
	h.releases = releases
}

// SetBranding attaches the BrandingManager so newly connected agents receive live branding sync.
func (h *Hub) SetBranding(b *BrandingManager) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.branding = b
}

// SetUIOriginPatterns configures allowed Origin host patterns for /ws/ui upgrades (used in dev mode).
func (h *Hub) SetUIOriginPatterns(patterns []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.originPatterns = append([]string(nil), patterns...)
}

// IsConnected returns whether machineID currently holds an active mTLS+yamux tunnel.
func (h *Hub) IsConnected(machineID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.agents[machineID]
	return ok
}

// OpenHTTPStream opens a new yamux stream to machineID for /viewer/{session_id}/* HTTP tunneling.
func (h *Hub) OpenHTTPStream(machineID string) (net.Conn, error) {
	h.mu.RLock()
	ag, ok := h.agents[machineID]
	h.mu.RUnlock()
	if !ok || ag.mux == nil {
		return nil, fmt.Errorf("machine %s is offline", machineID)
	}
	return ag.mux.Open()
}

// OpenSubStream opens a typed yamux sub-stream to machineID and writes its 4-byte protocol magic header.
func (h *Hub) OpenSubStream(machineID, magic string) (net.Conn, error) {
	if len(magic) != 4 {
		return nil, fmt.Errorf("stream magic must be 4 bytes, got %q", magic)
	}
	conn, err := h.OpenHTTPStream(machineID)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write([]byte(magic)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("writing stream magic %q: %w", magic, err)
	}
	return conn, nil
}

// SendCommand transmits a typed control envelope on yamux Stream 1 to machineID.
func (h *Hub) SendCommand(machineID, msgType, requestID string, payload any) error {
	h.mu.RLock()
	ag, ok := h.agents[machineID]
	h.mu.RUnlock()
	if !ok || ag == nil || ag.ctrl == nil {
		return fmt.Errorf("machine %s is not connected", machineID)
	}
	env, err := protocol.NewEnvelope(msgType, requestID, payload)
	if err != nil {
		return err
	}
	slog.Debug("hub sending command to agent", "machine_id", machineID, "type", msgType, "request_id", requestID)
	ag.writeMu.Lock()
	defer ag.writeMu.Unlock()
	return protocol.WriteFrame(ag.ctrl, env)
}

// BroadcastCommand sends a control command to every currently connected endpoint agent.
func (h *Hub) BroadcastCommand(msgType string, payload any) {
	h.mu.RLock()
	targets := make([]string, 0, len(h.agents))
	for id := range h.agents {
		targets = append(targets, id)
	}
	h.mu.RUnlock()

	for _, id := range targets {
		_ = h.SendCommand(id, msgType, "", payload)
	}
}

// DisconnectAgent closes an active agent yamux tunnel if currently connected.
func (h *Hub) DisconnectAgent(machineID string) {
	h.mu.Lock()
	ag, ok := h.agents[machineID]
	if ok {
		delete(h.agents, machineID)
	}
	h.mu.Unlock()
	if ok && ag != nil && ag.mux != nil {
		_ = ag.mux.Close()
	}
}

// Metrics returns the count of connected agents and active UI WebSocket subscribers.
func (h *Hub) Metrics() (connectedAgents int, connectedUIClients int) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.agents), len(h.uiClients)
}

// HandleAgentWS authenticates an endpoint's mTLS certificate against machines and upgrades to yamux.
func (h *Hub) HandleAgentWS(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		writeJSONError(w, http.StatusUnauthorized, "ERR_MTLS_REQUIRED", "mTLS client certificate required")
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	fp := hex.EncodeToString(sum[:])

	machine, err := h.store.GetMachineByCertFingerprint(r.Context(), fp)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			_, _ = h.store.AppendAudit(r.Context(), fp, "agent", "AUTH_FAIL", "", "", map[string]string{
				"reason": "unknown_client_cert_fingerprint",
			})
			writeJSONError(w, http.StatusForbidden, "ERR_UNKNOWN_AGENT", "unknown agent certificate")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "ERR_DB", "failed to verify agent identity")
		return
	}
	switch machine.ApprovalStatus {
	case "approved":
		// Proceed to WebSocket upgrade and yamux tunnel registration.
	case "pending":
		_, _ = h.store.AppendAudit(r.Context(), machine.ID, "agent", "AUTH_FAIL", machine.ID, "", map[string]string{
			"reason": "device_pending_approval",
		})
		writeJSONError(w, http.StatusForbidden, "ERR_DEVICE_PENDING_APPROVAL", "device enrollment is pending administrator approval")
		return
	case "revoked":
		_, _ = h.store.AppendAudit(r.Context(), machine.ID, "agent", "AUTH_FAIL", machine.ID, "", map[string]string{
			"reason": "device_revoked",
		})
		writeJSONError(w, http.StatusForbidden, "ERR_DEVICE_REVOKED", "device certificate has been revoked")
		return
	default:
		_, _ = h.store.AppendAudit(r.Context(), machine.ID, "agent", "AUTH_FAIL", machine.ID, "", map[string]string{
			"reason":          "device_not_approved",
			"approval_status": machine.ApprovalStatus,
		})
		writeJSONError(w, http.StatusForbidden, "ERR_DEVICE_NOT_APPROVED", "device is not approved")
		return
	}

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	wsConn.SetReadLimit(protocol.MaxControlFrameBytes)

	netConn := websocket.NetConn(context.Background(), wsConn, websocket.MessageBinary)
	muxCfg := yamux.DefaultConfig()
	muxCfg.MaxStreamWindowSize = 2 * 1024 * 1024
	muxCfg.EnableKeepAlive = true
	muxCfg.KeepAliveInterval = 20 * time.Second
	muxSess, err := yamux.Server(netConn, muxCfg)
	if err != nil {
		_ = netConn.Close()
		return
	}

	// Stream 1 is initiated by the agent immediately after yamux setup for typed JSON control traffic.
	ctrlStream, err := muxSess.Accept()
	if err != nil {
		_ = muxSess.Close()
		return
	}

	ag := &agentConn{
		machineID: machine.ID,
		hostname:  machine.Hostname,
		mux:       muxSess,
		ctrl:      ctrlStream,
	}

	h.mu.Lock()
	if prev, exists := h.agents[machine.ID]; exists {
		_ = prev.mux.Close()
	}
	h.agents[machine.ID] = ag
	h.mu.Unlock()
	slog.Debug("agent connected", "machine_id", machine.ID, "hostname", machine.Hostname, "remote_addr", r.RemoteAddr)

	h.broadcastMachineSnapshot(r.Context(), machine.ID)

	h.mu.RLock()
	bm := h.branding
	h.mu.RUnlock()
	if bm != nil {
		if cmd, err := bm.BuildAgentSyncCommand(r.Context()); err == nil {
			_ = h.SendCommand(machine.ID, protocol.MsgSyncBranding, "", cmd)
		}
	}

	h.readAgentControlLoop(ag)
	slog.Debug("agent disconnected", "machine_id", machine.ID, "hostname", machine.Hostname)

	h.mu.Lock()
	if current, exists := h.agents[machine.ID]; exists && current == ag {
		delete(h.agents, machine.ID)
	}
	h.mu.Unlock()

	_ = h.store.MarkMachineOffline(context.Background(), machine.ID)
	h.broadcastMachineSnapshot(context.Background(), machine.ID)
	_ = muxSess.Close()
}

func (h *Hub) readAgentControlLoop(ag *agentConn) {
	for {
		env, err := protocol.ReadFrame(ag.ctrl)
		if err != nil {
			return
		}
		h.dispatchAgentEvent(context.Background(), ag.machineID, env)
	}
}

func (h *Hub) dispatchAgentEvent(ctx context.Context, machineID string, env protocol.Envelope) {
	if env.Type != protocol.MsgLogEntry {
		slog.Debug("hub received agent event", "machine_id", machineID, "type", env.Type, "request_id", env.RequestID)
	}
	switch env.Type {
	case protocol.MsgHeartbeat:
		var ev protocol.HeartbeatEvent
		if err := env.DecodePayload(&ev); err != nil {
			return
		}
		if ev.Hostname != "" {
			h.mu.Lock()
			if ag, ok := h.agents[machineID]; ok {
				ag.hostname = ev.Hostname
			}
			h.mu.Unlock()
		}
		_ = h.store.UpdateMachineHeartbeat(ctx, machineID, ev.Hostname, ev.LANIP, ev.OSVersion, ev.AgentVersion, ev.TailRemoteVersion, ev.LoggedInUser, ev.SessionState, ev.TailRemoteRunning, ev.IntegrityOK)
		h.broadcastMachineSnapshot(ctx, machineID)
		h.mu.RLock()
		rm := h.releases
		h.mu.RUnlock()
		if rm != nil {
			rm.CheckAutoUpdate(ctx, machineID, ev)
		}

	case protocol.MsgConsentResult:
		var ev protocol.ConsentResultEvent
		if err := env.DecodePayload(&ev); err != nil {
			return
		}
		if ev.Granted {
			_, _ = h.store.db.ExecContext(ctx, "UPDATE sessions SET consent_status = 'granted' WHERE id = ? AND machine_id = ? AND status = 'awaiting_consent'", ev.SessionID, machineID)
		} else {
			now := time.Now().UTC()
			res, err := h.store.db.ExecContext(ctx, `
				UPDATE sessions
				SET consent_status = 'denied', status = 'ended', ended_at = ?, end_reason = ?, ephemeral_token = NULL, relay_hmac_key = NULL
				WHERE id = ? AND machine_id = ? AND status = 'awaiting_consent'`,
				now, defaultString(ev.Reason, "user_denied"), ev.SessionID, machineID,
			)
			if err != nil {
				return
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return
			}
			h.relay.RemoveSession(ev.SessionID)
			_, _ = h.store.AppendAudit(ctx, "endpoint-user", "endpoint", "SESSION_CONSENT_DENIED", machineID, "", map[string]string{
				"session_id": ev.SessionID,
				"reason":     ev.Reason,
			})
		}
		h.broadcastSessionByID(ctx, ev.SessionID)

	case protocol.MsgSessionReady:
		var ev protocol.SessionReadyEvent
		if err := env.DecodePayload(&ev); err != nil {
			return
		}
		now := time.Now().UTC()
		res, err := h.store.db.ExecContext(ctx, `
			UPDATE sessions
			SET status = 'active', consent_status = COALESCE(NULLIF(consent_status, 'pending'), 'granted'),
				ephemeral_token = ?, ice_ufrag = COALESCE(NULLIF(?, ''), ice_ufrag), viewer_connected = 0
			WHERE id = ? AND machine_id = ? AND status IN ('requested', 'awaiting_consent') AND expires_at > ?`,
			ev.EphemeralToken, ev.ICEUfrag, ev.SessionID, machineID, now,
		)
		if err != nil {
			return
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return
		}
		if sess, err := h.getSession(ctx, ev.SessionID); err == nil {
			_ = h.relay.RegisterSession(sess)
			h.BroadcastUI("SESSION_UPDATED", sess)
		}

	case protocol.MsgSessionViewerState:
		var ev protocol.SessionViewerStateEvent
		if err := env.DecodePayload(&ev); err != nil {
			return
		}
		h.SetSessionViewerConnected(ctx, ev.SessionID, machineID, ev.ViewerConnected)

	case protocol.MsgSessionStopped:
		var ev protocol.SessionStoppedEvent
		if err := env.DecodePayload(&ev); err != nil {
			return
		}
		h.finalizeSessionForMachine(ctx, ev.SessionID, machineID, defaultString(ev.Reason, "agent_stopped"))

	case protocol.MsgUnattendedApprovalResult:
		var ev protocol.UnattendedApprovalResultEvent
		if err := env.DecodePayload(&ev); err != nil {
			return
		}
		h.mu.RLock()
		um := h.unattended
		h.mu.RUnlock()
		if um != nil {
			_ = um.HandleApprovalResult(ctx, machineID, ev)
		}

	case protocol.MsgUpdateResult:
		var ev protocol.UpdateResultEvent
		if err := env.DecodePayload(&ev); err != nil {
			return
		}
		safeStatus := "unknown"
		switch strings.ToLower(strings.TrimSpace(ev.Status)) {
		case "succeeded", "failed", "rolled_back":
			safeStatus = strings.ToLower(strings.TrimSpace(ev.Status))
		}
		_, _ = h.store.AppendAudit(ctx, machineID, "agent", "UPDATE_"+stringsToUpper(safeStatus), machineID, "", ev)
		h.BroadcastUI("UPDATE_RESULT", ev)

	case protocol.MsgIntegrityViolation:
		var ev protocol.IntegrityViolationEvent
		if err := env.DecodePayload(&ev); err != nil {
			return
		}
		_, _ = h.store.db.ExecContext(ctx, "UPDATE machines SET integrity_ok = 0 WHERE id = ?", machineID)
		_, _ = h.store.AppendAudit(ctx, machineID, "agent", "INTEGRITY_VIOLATION", machineID, "", ev)
		h.broadcastMachineSnapshot(ctx, machineID)
		h.BroadcastUI("INTEGRITY_VIOLATION", map[string]any{
			"machine_id": machineID,
			"code":       ev.Code,
			"details":    ev.Details,
		})

	case protocol.MsgLogEntry:
		var ev protocol.LogEntryEvent
		if err := env.DecodePayload(&ev); err != nil {
			return
		}
		h.mu.RLock()
		lb := h.logs
		hostname := ""
		if ag, ok := h.agents[machineID]; ok && ag != nil {
			hostname = ag.hostname
		}
		h.mu.RUnlock()
		if hostname == "" && h.store != nil {
			if m, err := h.store.GetMachine(ctx, machineID); err == nil {
				hostname = m.Hostname
			}
		}
		if lb != nil {
			lb.Append(LogRecord{
				Timestamp: ev.Timestamp,
				Origin:    "agent",
				MachineID: machineID,
				Hostname:  hostname,
				Level:     ev.Level,
				Message:   ev.Message,
				Source:    ev.Source,
				Attrs:     ev.Attrs,
			})
		}
	}
}

func (h *Hub) finalizeSession(ctx context.Context, sessionID, reason string) {
	h.finalizeSessionForMachine(ctx, sessionID, "", reason)
}

func (h *Hub) finalizeSessionForMachine(ctx context.Context, sessionID, expectedMachineID, reason string) {
	revokeActorID, revokeActorRole := "", ""
	if reason == "user_disconnected" {
		revokeActorID, revokeActorRole = "endpoint-user", "endpoint"
	}
	h.finalizeSessionWithGrantRevokeForMachine(ctx, sessionID, expectedMachineID, reason, revokeActorID, revokeActorRole)
}

func (h *Hub) finalizeSessionWithGrantRevoke(ctx context.Context, sessionID, reason, revokeActorID, revokeActorRole string) {
	h.finalizeSessionWithGrantRevokeForMachine(ctx, sessionID, "", reason, revokeActorID, revokeActorRole)
}

func (h *Hub) finalizeSessionWithGrantRevokeForMachine(ctx context.Context, sessionID, expectedMachineID, reason, revokeActorID, revokeActorRole string) {
	sess, err := h.getSession(ctx, sessionID)
	if err != nil {
		return
	}
	if expectedMachineID != "" && sess.MachineID != expectedMachineID {
		return
	}
	if sess.Status == "ended" || sess.Status == "killed" {
		return
	}
	now := time.Now().UTC()
	_, _ = h.store.db.ExecContext(ctx, `
		UPDATE sessions
		SET status = 'ended', ended_at = ?, end_reason = ?, ephemeral_token = NULL, relay_hmac_key = NULL, viewer_connected = 0
		WHERE id = ?`,
		now, reason, sessionID,
	)
	h.relay.RemoveSession(sessionID)

	action := "SESSION_ENDED"
	if sess.SessionMode == protocol.SessionModeUnattended {
		action = "UNATTENDED_SESSION_ENDED"
	}
	auditMeta := map[string]any{
		"session_id":          sess.ID,
		"session_mode":        sess.SessionMode,
		"unattended_grant_id": sess.UnattendedGrantID,
		"end_reason":          reason,
	}
	if sess.Reason != "" {
		auditMeta["reason"] = sess.Reason
	}
	_, _ = h.store.AppendAudit(ctx, sess.TechnicianID, "technician", action, sess.MachineID, sess.TicketRef, auditMeta)

	// Broadcast UNATTENDED_GRANT_UPDATED before SESSION_UPDATED so the console never flickers
	// a stopped maintenance session back into Approved Maintenance Sessions.
	if sess.UnattendedGrantID != "" && revokeActorID != "" {
		h.mu.RLock()
		um := h.unattended
		h.mu.RUnlock()
		if um != nil {
			um.RevokeGrantForStoppedSession(ctx, sess.UnattendedGrantID, revokeActorID, revokeActorRole, reason)
		}
	}

	h.broadcastSessionByID(ctx, sessionID)
}

func (h *Hub) getSession(ctx context.Context, sessionID string) (Session, error) {
	var sess Session
	var grantID, token, hmacKey, ufrag, endReason sql.NullString
	var endedAt sql.NullTime
	var viewerConnInt int
	err := h.store.db.QueryRowContext(ctx, `
		SELECT s.id, s.machine_id, COALESCE(m.hostname, ''), s.technician_id, s.technician_name,
			s.auth_provider, s.ticket_ref, COALESCE(s.reason, ''), s.session_mode, s.unattended_grant_id, s.consent_status,
			s.status, COALESCE(s.viewer_connected, 0), s.ephemeral_token, s.relay_hmac_key, s.ice_ufrag, s.started_at, s.expires_at,
			s.ended_at, s.end_reason
		FROM sessions s
		LEFT JOIN machines m ON m.id = s.machine_id
		WHERE s.id = ?`, sessionID).Scan(
		&sess.ID, &sess.MachineID, &sess.Hostname, &sess.TechnicianID, &sess.TechnicianName,
		&sess.AuthProvider, &sess.TicketRef, &sess.Reason, &sess.SessionMode, &grantID, &sess.ConsentStatus,
		&sess.Status, &viewerConnInt, &token, &hmacKey, &ufrag, &sess.StartedAt, &sess.ExpiresAt,
		&endedAt, &endReason,
	)
	if err != nil {
		return Session{}, err
	}
	sess.ViewerConnected = viewerConnInt != 0
	sess.UnattendedGrantID = grantID.String
	sess.EphemeralToken = token.String
	sess.RelayHMACKey = hmacKey.String
	sess.ICEUfrag = ufrag.String
	if endedAt.Valid {
		t := endedAt.Time.UTC()
		sess.EndedAt = &t
	}
	sess.EndReason = endReason.String
	if sess.Status == "active" || sess.Status == "awaiting_consent" || sess.Status == "requested" {
		sess.ViewerPath = "/viewer/" + sess.ID + "/"
	}
	return sess, nil
}

// ListActiveSessions returns non-terminated sessions enriched with viewer_path (never secrets).
func (h *Hub) ListActiveSessions(ctx context.Context) ([]Session, error) {
	rows, err := h.store.db.QueryContext(ctx, `
		SELECT s.id, s.machine_id, COALESCE(m.hostname, ''), s.technician_id, s.technician_name,
			s.auth_provider, s.ticket_ref, COALESCE(s.reason, ''), s.session_mode, COALESCE(s.unattended_grant_id, ''),
			s.consent_status, s.status, COALESCE(s.viewer_connected, 0), s.started_at, s.expires_at
		FROM sessions s
		LEFT JOIN machines m ON m.id = s.machine_id
		WHERE s.status IN ('requested', 'awaiting_consent', 'active')
		ORDER BY s.started_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Session, 0)
	for rows.Next() {
		var s Session
		var viewerConnInt int
		if err := rows.Scan(&s.ID, &s.MachineID, &s.Hostname, &s.TechnicianID, &s.TechnicianName,
			&s.AuthProvider, &s.TicketRef, &s.Reason, &s.SessionMode, &s.UnattendedGrantID,
			&s.ConsentStatus, &s.Status, &viewerConnInt, &s.StartedAt, &s.ExpiresAt); err != nil {
			return nil, err
		}
		s.ViewerConnected = viewerConnInt != 0
		s.ViewerPath = "/viewer/" + s.ID + "/"
		out = append(out, s)
	}
	return out, rows.Err()
}

// DisconnectUISession closes any live /ws/ui connections bound to operator session sessID.
func (h *Hub) DisconnectUISession(sessID string) {
	if h == nil || strings.TrimSpace(sessID) == "" {
		return
	}
	h.mu.Lock()
	var targets []*uiClient
	for id, c := range h.uiClients {
		if c.userSessionID == sessID {
			targets = append(targets, c)
			delete(h.uiClients, id)
		}
	}
	h.mu.Unlock()
	for _, c := range targets {
		_ = c.conn.Close(websocket.StatusPolicyViolation, "session revoked")
	}
}

// HandleUIWS upgrades authenticated Console browsers to receive role-appropriate snapshots and delta events.
func (h *Hub) HandleUIWS(w http.ResponseWriter, r *http.Request) {
	id, ok := IdentityFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
		return
	}
	var expiresAt time.Time
	if strings.TrimSpace(id.ExpiresAt) != "" {
		if parsed, parseErr := time.Parse(time.RFC3339, id.ExpiresAt); parseErr == nil {
			expiresAt = parsed.UTC()
		}
	}
	if !expiresAt.IsZero() && !time.Now().UTC().Before(expiresAt) {
		writeJSONError(w, http.StatusUnauthorized, "ERR_SESSION_EXPIRED", "session expired")
		return
	}
	var acceptOpts *websocket.AcceptOptions
	h.mu.RLock()
	if len(h.originPatterns) > 0 {
		acceptOpts = &websocket.AcceptOptions{
			OriginPatterns: append([]string(nil), h.originPatterns...),
		}
	}
	h.mu.RUnlock()

	wsConn, err := websocket.Accept(w, r, acceptOpts)
	if err != nil {
		return
	}

	client := &uiClient{
		id:            protocol.NewUUID(),
		userSessionID: id.SessionID,
		role:          id.Role,
		expiresAt:     expiresAt,
		conn:          wsConn,
		send:          make(chan []byte, 256),
	}

	h.mu.Lock()
	h.uiClients[client.id] = client
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.uiClients, client.id)
		h.mu.Unlock()
		_ = wsConn.Close(websocket.StatusNormalClosure, "closing")
	}()

	// Send initial role-filtered snapshot.
	snap := h.buildSnapshot(r.Context(), id.Role)
	if raw, err := json.Marshal(UIEvent{Type: "SNAPSHOT", Payload: snap}); err == nil {
		_ = wsConn.Write(r.Context(), websocket.MessageText, raw)
	}

	var ctx context.Context
	var cancel context.CancelFunc
	if !expiresAt.IsZero() {
		ctx, cancel = context.WithDeadline(r.Context(), expiresAt)
	} else {
		ctx, cancel = context.WithCancel(r.Context())
	}
	defer cancel()

	go func() {
		defer cancel()
		for {
			if _, _, err := wsConn.Read(ctx); err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-client.send:
			wCtx, wCancel := context.WithTimeout(ctx, 5*time.Second)
			err := wsConn.Write(wCtx, websocket.MessageText, msg)
			wCancel()
			if err != nil {
				return
			}
		}
	}
}

func (h *Hub) buildSnapshot(ctx context.Context, role string) map[string]any {
	machines, _ := h.store.ListMachines(ctx)
	for i := range machines {
		machines[i].Connected = h.IsConnected(machines[i].ID)
	}
	sessions, _ := h.ListActiveSessions(ctx)

	var grants []UnattendedGrant
	h.mu.RLock()
	um := h.unattended
	rm := h.releases
	lb := h.logs
	h.mu.RUnlock()
	if um != nil {
		grants, _ = um.ListGrants(ctx)
	}

	snap := map[string]any{
		"machines":          machines,
		"sessions":          sessions,
		"unattended_grants": grants,
	}
	if lb != nil {
		snap["logs"] = lb.Snapshot()
	}
	if role == RoleAdmin && rm != nil {
		rels, _ := rm.ListReleases(ctx)
		snap["releases"] = rels
	}
	if role == RoleAdmin || role == RoleAuditor {
		logs, _ := h.store.ListAuditLogs(ctx, 100, false, "")
		snap["audit_logs"] = logs
	}
	return snap
}

// BroadcastUI pushes an event to connected UI WebSocket clients (respecting role visibility for admin/auditor payloads).
func (h *Hub) BroadcastUI(eventType string, payload any) {
	raw, err := json.Marshal(UIEvent{Type: eventType, Payload: payload})
	if err != nil {
		return
	}
	h.mu.RLock()
	clients := make([]*uiClient, 0, len(h.uiClients))
	for _, c := range h.uiClients {
		if eventType == "RELEASE_UPDATED" && c.role != RoleAdmin {
			continue
		}
		clients = append(clients, c)
	}
	h.mu.RUnlock()

	for _, c := range clients {
		select {
		case c.send <- raw:
		default:
		}
	}
}

func (h *Hub) broadcastMachineSnapshot(ctx context.Context, machineID string) {
	m, err := h.store.GetMachine(ctx, machineID)
	if err != nil {
		return
	}
	m.Connected = h.IsConnected(machineID)
	h.BroadcastUI("MACHINE_UPDATED", m)
}

func (h *Hub) broadcastSessionByID(ctx context.Context, sessionID string) {
	sess, err := h.getSession(ctx, sessionID)
	if err != nil {
		return
	}
	h.BroadcastUI("SESSION_UPDATED", sess)
}

func defaultString(val, fallback string) string {
	if val != "" {
		return val
	}
	return fallback
}

func stringsToUpper(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}
