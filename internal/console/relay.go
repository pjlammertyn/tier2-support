package console

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tier2-support/internal/protocol"
)

// UDPWriter abstracts sending UDP datagrams (satisfied by *net.UDPConn and test mocks).
type UDPWriter interface {
	WriteToUDP(b []byte, addr *net.UDPAddr) (int, error)
}

// StreamOpener opens an HTTP tunnel stream over an agent's mTLS+yamux session.
type StreamOpener interface {
	OpenHTTPStream(machineID string) (net.Conn, error)
}

// RelayCommandSender is optionally implemented by StreamOpener (e.g. *Hub) to send Stream 1 commands.
type RelayCommandSender interface {
	SendCommand(machineID, msgType, requestID string, payload any) error
}

// RelayRoute tracks active HTTP/yamux streams and UDP 3478 NAT bindings for a single support session.
type RelayRoute struct {
	SessionID            string
	SessionUUID          [16]byte
	MachineID            string
	TechnicianID         string
	EphemeralToken       string
	HMACKey              []byte
	ICEUfrag             string
	ICEPwd               string
	ViewerIP             net.IP
	AgentAddr            *net.UDPAddr
	BrowserAddr          *net.UDPAddr
	ExpiresAt            time.Time
	lastRegisterTS       time.Time
	mediaReplay          protocol.ReplayWindow
	outboundSeq          atomic.Uint64
	lastActivityUnixNano atomic.Int64
	agentMediaLogged     bool
	browserMediaLogged   bool
	activeWS             int
	lastBrowserMedia     time.Time
	viewerConnected      bool
}

// Relay multiplexes /viewer/{session_id}/* HTTP/SDP traffic and single-port UDP 3478 WebRTC media.
type Relay struct {
	store         *Store
	publicUDPIP   string
	publicPort    int
	viewerHost    string
	viewerSecret  []byte
	streamOpener  StreamOpener
	onViewerState func(sessionID string, connected bool)

	mu           sync.RWMutex
	launchTokens map[string]*viewerLaunchToken
	routes       map[string]*RelayRoute
	byUUID       map[[16]byte]*RelayRoute
	byUfrag      map[string]*RelayRoute
	byBrowser    map[string]*RelayRoute
	streams      map[string]map[io.Closer]struct{}
	viewerConns  map[string]map[io.Closer]struct{}
	udpConn      *net.UDPConn
	sweepStarted bool
	sweepStop    chan struct{}
	sweepDone    chan struct{}
	closeOnce    sync.Once
}

// NewRelay constructs a Console HTTP/SDP/UDP relay engine.
func NewRelay(store *Store, publicUDPIP string, publicPort int) *Relay {
	if publicPort <= 0 {
		publicPort = 3478
	}
	return &Relay{
		store:       store,
		publicUDPIP: publicUDPIP,
		publicPort:  publicPort,
		routes:       make(map[string]*RelayRoute),
		launchTokens: make(map[string]*viewerLaunchToken),
		byUUID:       make(map[[16]byte]*RelayRoute),
		byUfrag:     make(map[string]*RelayRoute),
		byBrowser:   make(map[string]*RelayRoute),
		streams:     make(map[string]map[io.Closer]struct{}),
		viewerConns: make(map[string]map[io.Closer]struct{}),
		sweepStop:   make(chan struct{}),
		sweepDone:   make(chan struct{}),
	}
}

func (rl *Relay) ensureSweeper() {
	rl.mu.Lock()
	if rl.sweepStarted {
		rl.mu.Unlock()
		return
	}
	rl.sweepStarted = true
	stop := rl.sweepStop
	done := rl.sweepDone
	rl.mu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-ticker.C:
				rl.sweepIdleViewers(now)
			}
		}
	}()
}

func (rl *Relay) sweepIdleViewers(now time.Time) {
	type transition struct {
		sessID    string
		connected bool
		cb        func(string, bool)
	}
	var transitions []transition
	rl.mu.Lock()
	for sessID, route := range rl.routes {
		if ch, conn, cb := rl.updateRouteViewerStateLocked(route, now); ch && cb != nil {
			transitions = append(transitions, transition{sessID: sessID, connected: conn, cb: cb})
		}
	}
	rl.mu.Unlock()
	for _, tr := range transitions {
		tr.cb(tr.sessID, tr.connected)
	}
}

// Close stops background idle sweeping, closes the UDP listener, and purges all active routes and streams.
func (rl *Relay) Close() {
	if rl == nil {
		return
	}
	rl.closeOnce.Do(func() {
		close(rl.sweepStop)
		rl.mu.Lock()
		conn := rl.udpConn
		rl.udpConn = nil
		started := rl.sweepStarted
		rl.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		if started {
			<-rl.sweepDone
		}
		rl.PurgeAll()
	})
}

// CloseViewerForSession closes all active viewer streams and WebSocket connections owned by operator session sessID.
func (rl *Relay) CloseViewerForSession(sessID string) {
	if rl == nil || strings.TrimSpace(sessID) == "" {
		return
	}
	rl.mu.Lock()
	conns := rl.viewerConns[sessID]
	delete(rl.viewerConns, sessID)
	rl.mu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
}

func (rl *Relay) trackViewerConn(userSessID string, c io.Closer) {
	if userSessID == "" || c == nil {
		return
	}
	rl.mu.Lock()
	set, ok := rl.viewerConns[userSessID]
	if !ok {
		set = make(map[io.Closer]struct{})
		rl.viewerConns[userSessID] = set
	}
	set[c] = struct{}{}
	rl.mu.Unlock()
}

func (rl *Relay) untrackViewerConn(userSessID string, c io.Closer) {
	if userSessID == "" || c == nil {
		return
	}
	rl.mu.Lock()
	if set, ok := rl.viewerConns[userSessID]; ok {
		delete(set, c)
		if len(set) == 0 {
			delete(rl.viewerConns, userSessID)
		}
	}
	rl.mu.Unlock()
}

// SetStreamOpener sets the yamux stream opener used by /viewer/{id}/*.
func (rl *Relay) SetStreamOpener(opener StreamOpener) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.streamOpener = opener
}

// SetViewerStateHandler registers a callback invoked when a session's browser viewer connects or disconnects.
func (rl *Relay) SetViewerStateHandler(fn func(sessionID string, connected bool)) {
	rl.mu.Lock()
	rl.onViewerState = fn
	rl.mu.Unlock()
}

func (rl *Relay) updateRouteViewerStateLocked(route *RelayRoute, now time.Time) (bool, bool, func(string, bool)) {
	if route == nil {
		return false, false, nil
	}
	cur := route.activeWS > 0 || (!route.lastBrowserMedia.IsZero() && now.Sub(route.lastBrowserMedia) < 4*time.Second)
	if cur == route.viewerConnected {
		return false, cur, nil
	}
	route.viewerConnected = cur
	return true, cur, rl.onViewerState
}

// ActiveSessionCount returns the number of active relay session routes.
func (rl *Relay) ActiveSessionCount() int {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	return len(rl.routes)
}

// RegisterSession installs or updates a session route in the relay table.
func (rl *Relay) RegisterSession(sess Session) error {
	uuidBytes, err := protocol.ParseUUIDBytes(sess.ID)
	if err != nil {
		return fmt.Errorf("invalid session UUID %q: %w", sess.ID, err)
	}
	keyCopy := append([]byte(nil), []byte(sess.RelayHMACKey)...)
	route := &RelayRoute{
		SessionID:      sess.ID,
		SessionUUID:    uuidBytes,
		MachineID:      sess.MachineID,
		TechnicianID:   sess.TechnicianID,
		EphemeralToken: sess.EphemeralToken,
		HMACKey:        keyCopy,
		ICEUfrag:       sess.ICEUfrag,
		ExpiresAt:      sess.ExpiresAt,
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()
	if existing, ok := rl.routes[sess.ID]; ok {
		route.AgentAddr = existing.AgentAddr
		route.BrowserAddr = existing.BrowserAddr
		route.ViewerIP = existing.ViewerIP
		route.lastRegisterTS = existing.lastRegisterTS
		if route.ICEUfrag == "" {
			route.ICEUfrag = existing.ICEUfrag
		}
		if route.ICEPwd == "" {
			route.ICEPwd = existing.ICEPwd
		}
		if route.EphemeralToken == "" {
			route.EphemeralToken = existing.EphemeralToken
		}
		if len(route.HMACKey) == 0 {
			route.HMACKey = existing.HMACKey
		}
	}
	rl.routes[sess.ID] = route
	rl.byUUID[uuidBytes] = route
	if route.ICEUfrag != "" {
		rl.byUfrag[route.ICEUfrag] = route
	}
	return nil
}

// BindUfrag associates a TailRemote ICE ufrag with an active session route.
func (rl *Relay) BindUfrag(sessionID, ufrag string) {
	rl.BindICEParams(sessionID, ufrag, "")
}

// BindICEParams associates a TailRemote ICE ufrag and optional ice-pwd with an active session route.
func (rl *Relay) BindICEParams(sessionID, ufrag, icePwd string) {
	if sessionID == "" || (ufrag == "" && icePwd == "") {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if route, ok := rl.routes[sessionID]; ok {
		if ufrag != "" {
			if route.ICEUfrag != "" && route.ICEUfrag != ufrag && rl.byUfrag[route.ICEUfrag] == route {
				delete(rl.byUfrag, route.ICEUfrag)
			}
			route.ICEUfrag = ufrag
			rl.byUfrag[ufrag] = route
		}
		if icePwd != "" {
			route.ICEPwd = icePwd
		}
	}
}

// HasActiveMachineRoute reports whether any session route exists for machineID.
func (rl *Relay) HasActiveMachineRoute(machineID string) bool {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	now := time.Now().UTC()
	for _, r := range rl.routes {
		if r.MachineID == machineID && now.Before(r.ExpiresAt) {
			return true
		}
	}
	return false
}

// RemoveSession removes a session from UDP routing, closes active yamux streams, and zeroes keys.
func (rl *Relay) RemoveSession(sessionID string) {
	rl.mu.Lock()
	route, ok := rl.routes[sessionID]
	if ok {
		delete(rl.routes, sessionID)
		if rl.byUUID[route.SessionUUID] == route {
			delete(rl.byUUID, route.SessionUUID)
		}
		if route.ICEUfrag != "" && rl.byUfrag[route.ICEUfrag] == route {
			delete(rl.byUfrag, route.ICEUfrag)
		}
		if route.BrowserAddr != nil {
			key := route.BrowserAddr.String()
			if rl.byBrowser[key] == route {
				delete(rl.byBrowser, key)
			}
		}
		for i := range route.HMACKey {
			route.HMACKey[i] = 0
		}
		route.EphemeralToken = ""
		route.ICEPwd = ""
	}
	conns := rl.streams[sessionID]
	delete(rl.streams, sessionID)
	rl.mu.Unlock()

	for c := range conns {
		_ = c.Close()
	}
}

// PurgeAll immediately tears down every active relay route and stream across the fleet.
func (rl *Relay) PurgeAll() {
	rl.mu.Lock()
	for _, route := range rl.routes {
		for i := range route.HMACKey {
			route.HMACKey[i] = 0
		}
		route.EphemeralToken = ""
	}
	var toClose []io.Closer
	for _, set := range rl.streams {
		for c := range set {
			toClose = append(toClose, c)
		}
	}
	for _, set := range rl.viewerConns {
		for c := range set {
			toClose = append(toClose, c)
		}
	}
	rl.routes = make(map[string]*RelayRoute)
	rl.byUUID = make(map[[16]byte]*RelayRoute)
	rl.byUfrag = make(map[string]*RelayRoute)
	rl.byBrowser = make(map[string]*RelayRoute)
	rl.streams = make(map[string]map[io.Closer]struct{})
	rl.viewerConns = make(map[string]map[io.Closer]struct{})
	rl.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
}

func (rl *Relay) trackStream(sessionID string, c io.Closer) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	set, ok := rl.streams[sessionID]
	if !ok {
		set = make(map[io.Closer]struct{})
		rl.streams[sessionID] = set
	}
	set[c] = struct{}{}
}

func (rl *Relay) untrackStream(sessionID string, c io.Closer) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if set, ok := rl.streams[sessionID]; ok {
		delete(set, c)
	}
}

// StartUDPServer binds the single UDP :3478 multiplexer socket and serves until ctx is cancelled.
func (rl *Relay) StartUDPServer(ctx context.Context, listenAddr string) (net.Addr, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolving UDP listen addr %q: %w", listenAddr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listening UDP %q: %w", listenAddr, err)
	}
	rl.mu.Lock()
	rl.udpConn = conn
	rl.mu.Unlock()
	rl.ensureSweeper()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	go rl.serveUDPLoop(ctx, conn)
	return conn.LocalAddr(), nil
}

func (rl *Relay) serveUDPLoop(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, srcAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n == 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		rl.HandleUDPPacket(conn, srcAddr, pkt)
	}
}

// HandleUDPPacket demultiplexes a single incoming UDP 3478 datagram from either an agent (T2SP) or a browser (STUN/DTLS-SRTP).
func (rl *Relay) HandleUDPPacket(conn UDPWriter, srcAddr *net.UDPAddr, pkt []byte) {
	if protocol.IsT2SPFrame(pkt) {
		rl.handleAgentPacket(srcAddr, pkt, conn)
		return
	}
	rl.handleBrowserPacket(srcAddr, pkt, conn)
}

func (rl *Relay) handleAgentPacket(srcAddr *net.UDPAddr, pkt []byte, conn UDPWriter) {
	frame, err := protocol.DecodeUDPFrame(pkt)
	if err != nil {
		slog.Debug("UDP relay dropped invalid agent frame", "src", srcAddr.String(), "len", len(pkt), "error", err)
		return
	}
	rl.mu.Lock()
	route, ok := rl.byUUID[frame.SessionUUID]
	if !ok || time.Now().UTC().After(route.ExpiresAt) {
		rl.mu.Unlock()
		slog.Debug("UDP relay dropped agent frame for unknown/expired session", "src", srcAddr.String(), "type", frame.Type)
		return
	}
	hmacKey := append([]byte(nil), route.HMACKey...)
	sessID := route.SessionID
	rl.mu.Unlock()

	if err := frame.VerifyHMAC(hmacKey); err != nil {
		slog.Debug("UDP relay dropped agent frame with invalid HMAC", "session_id", sessID, "src", srcAddr.String())
		return
	}

	switch frame.Type {
	case protocol.FrameTypeRegister:
		ts, err := protocol.DecodeRegisterTimestamp(frame.Payload)
		if err != nil {
			slog.Debug("UDP relay dropped malformed agent register", "session_id", sessID, "src", srcAddr.String(), "error", err)
			return
		}
		delta := time.Since(ts)
		if delta < -60*time.Second || delta > 60*time.Second {
			slog.Debug("UDP relay dropped stale agent register", "session_id", sessID, "src", srcAddr.String(), "skew_seconds", delta.Seconds())
			return
		}
		var registeredAddr string
		var agentSessID string
		rl.mu.Lock()
		if r, exists := rl.byUUID[frame.SessionUUID]; exists {
			if !r.lastRegisterTS.IsZero() && !ts.After(r.lastRegisterTS) {
				rl.mu.Unlock()
				slog.Debug("UDP relay dropped replayed agent register", "session_id", sessID, "src", srcAddr.String())
				return
			}
			r.lastRegisterTS = ts
			if r.AgentAddr == nil || r.AgentAddr.String() != srcAddr.String() {
				registeredAddr = srcAddr.String()
				agentSessID = r.SessionID
			}
			r.AgentAddr = copyUDPAddr(srcAddr)
		}
		rl.mu.Unlock()
		if registeredAddr != "" {
			slog.Info("UDP relay agent registered", "session_id", agentSessID, "agent_addr", registeredAddr)
		}
	case protocol.FrameTypeMedia:
		seq, media, err := protocol.DecodeMediaPayload(frame.Payload)
		if err != nil || len(media) > protocol.MaxUDPMediaPayloadBytes {
			slog.Debug("UDP relay dropped malformed agent media frame", "session_id", sessID, "src", srcAddr.String(), "error", err)
			return
		}
		var firstMedia bool
		rl.mu.Lock()
		r, exists := rl.byUUID[frame.SessionUUID]
		if !exists {
			rl.mu.Unlock()
			return
		}
		if !r.mediaReplay.Accept(seq) {
			rl.mu.Unlock()
			return
		}
		browserAddr := copyUDPAddr(r.BrowserAddr)
		if browserAddr != nil && !r.agentMediaLogged {
			r.agentMediaLogged = true
			firstMedia = true
		}
		rl.mu.Unlock()

		if firstMedia {
			slog.Debug("UDP relay forwarding agent media to browser", "session_id", sessID, "agent_addr", srcAddr.String(), "browser_addr", browserAddr.String(), "bytes", len(media))
		}
		if browserAddr != nil && conn != nil && len(media) > 0 {
			_, _ = conn.WriteToUDP(media, browserAddr)
		}
	}
}

func (rl *Relay) handleBrowserPacket(srcAddr *net.UDPAddr, pkt []byte, conn UDPWriter) {
	rl.ensureSweeper()
	var route *RelayRoute
	var browserBound bool
	var boundSessID string
	var isSTUN bool
	if localUfrag, _, ok := protocol.ExtractSTUNUsername(pkt); ok && localUfrag != "" {
		isSTUN = true
		rl.mu.RLock()
		candidate, exists := rl.byUfrag[localUfrag]
		var icePwd string
		var viewerIP net.IP
		var expiresAt time.Time
		if exists {
			icePwd = candidate.ICEPwd
			viewerIP = candidate.ViewerIP
			expiresAt = candidate.ExpiresAt
		}
		rl.mu.RUnlock()

		if exists && time.Now().UTC().Before(expiresAt) {
			if icePwd != "" && !protocol.VerifySTUNMessageIntegrity(pkt, icePwd) {
				slog.Debug("UDP relay dropped STUN packet with invalid MESSAGE-INTEGRITY", "src", srcAddr.String())
				return
			}
			if len(viewerIP) > 0 && srcAddr != nil && srcAddr.IP != nil {
				vLoop := viewerIP.IsLoopback()
				sLoop := srcAddr.IP.IsLoopback()
				sameFam := (viewerIP.To4() != nil) == (srcAddr.IP.To4() != nil)
				if vLoop != sLoop || (!vLoop && sameFam && !viewerIP.Equal(srcAddr.IP)) {
					slog.Debug("UDP relay dropped STUN packet from unexpected IP", "src", srcAddr.String())
					return
				}
			}
			rl.mu.Lock()
			if r, still := rl.byUfrag[localUfrag]; still && r == candidate && time.Now().UTC().Before(r.ExpiresAt) {
				if r.BrowserAddr == nil || r.BrowserAddr.String() != srcAddr.String() {
					if r.BrowserAddr != nil {
						oldKey := r.BrowserAddr.String()
						if rl.byBrowser[oldKey] == r {
							delete(rl.byBrowser, oldKey)
						}
					}
					browserBound = true
					boundSessID = r.SessionID
				}
				r.BrowserAddr = copyUDPAddr(srcAddr)
				rl.byBrowser[srcAddr.String()] = r
				route = r
			}
			rl.mu.Unlock()
		}
	} else {
		rl.mu.RLock()
		if r, exists := rl.byBrowser[srcAddr.String()]; exists && time.Now().UTC().Before(r.ExpiresAt) {
			route = r
		}
		rl.mu.RUnlock()
	}

	if isSTUN {
		slog.Debug("UDP relay browser STUN packet", "src", srcAddr.String(), "matched_route", route != nil, "bytes", len(pkt))
	}
	if route == nil {
		return
	}

	rl.mu.Lock()
	agentAddr := copyUDPAddr(route.AgentAddr)
	hmacKey := append([]byte(nil), route.HMACKey...)
	sessionUUID := route.SessionUUID
	sessID := route.SessionID
	var firstMedia bool
	if !isSTUN && agentAddr != nil && !route.browserMediaLogged {
		route.browserMediaLogged = true
		firstMedia = true
	}
	now := time.Now()
	route.lastBrowserMedia = now
	route.lastActivityUnixNano.Store(now.UnixNano())
	stateChanged, stateConnected, stateCB := rl.updateRouteViewerStateLocked(route, now)
	rl.mu.Unlock()
	if stateChanged && stateCB != nil {
		stateCB(sessID, stateConnected)
	}

	if browserBound {
		if agentAddr != nil {
			slog.Info("UDP relay browser bound", "session_id", boundSessID, "browser_addr", srcAddr.String(), "agent_registered", true)
		} else {
			slog.Warn("UDP relay browser packet waiting for agent registration", "session_id", boundSessID, "browser_addr", srcAddr.String())
		}
	}
	if firstMedia {
		slog.Debug("UDP relay forwarding browser media to agent", "session_id", sessID, "browser_addr", srcAddr.String(), "agent_addr", agentAddr.String(), "bytes", len(pkt))
	}

	if agentAddr == nil || len(hmacKey) == 0 || conn == nil || len(pkt) > protocol.MaxUDPMediaPayloadBytes {
		return
	}
	seq := route.outboundSeq.Add(1)
	wrapped := protocol.EncodeMediaPayload(seq, pkt)
	framed := protocol.EncodeUDPFrame(protocol.FrameTypeMediaC2A, sessionUUID, hmacKey, wrapped)
	_, _ = conn.WriteToUDP(framed, agentAddr)
}

// ServeViewer proxies /viewer/{session_id}/* over yamux to 127.0.0.1:7444 with server-side token injection and SDP rewriting.
func (rl *Relay) ServeViewer(w http.ResponseWriter, r *http.Request, id *Identity) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/viewer/")
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) == 0 || parts[0] == "" {
		writeJSONError(w, http.StatusNotFound, "ERR_SESSION_NOT_FOUND", "missing session_id")
		return
	}
	sessionID := parts[0]
	if r.URL.Path == "/viewer/"+sessionID {
		q := r.URL.Query()
		q.Del("token")
		dest := "/viewer/" + sessionID + "/"
		if enc := q.Encode(); enc != "" {
			dest += "?" + enc
		}
		http.Redirect(w, r, dest, http.StatusTemporaryRedirect)
		return
	}
	subPath := "/"
	if len(parts) == 2 && parts[1] != "" {
		subPath = "/" + parts[1]
	}

	sess, err := rl.lookupViewerSession(r.Context(), sessionID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "ERR_SESSION_NOT_FOUND", "session not found")
		return
	}
	if id.Role != RoleAdmin && sess.TechnicianID != id.Subject {
		writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", "session belongs to another technician")
		return
	}
	if sess.Status != "active" && sess.Status != "awaiting_consent" {
		writeJSONError(w, http.StatusGone, "ERR_SESSION_INACTIVE", "session is not active")
		return
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		writeJSONError(w, http.StatusGone, "ERR_SESSION_EXPIRED", "session has expired")
		return
	}
	if sess.EphemeralToken == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_SESSION_NOT_READY", "endpoint tunnel is not ready yet")
		return
	}

	// Block TailRemote's built-in file transfer endpoints by policy so every
	// file movement passes through the Console's audited File Transfer tab.
	if subPath == "/api/files" || strings.HasPrefix(subPath, "/api/files/") {
		if rl.store != nil {
			_, _ = rl.store.AppendAudit(r.Context(), id.Subject, id.Role, "TAILREMOTE_FILE_TRANSFER_BLOCKED", sess.MachineID, sess.TicketRef, map[string]string{
				"session_id": sessionID,
				"sub_path":   subPath,
				"method":     r.Method,
				"reason":     "disabled_by_policy",
			})
		}
		writeJSONError(
			w,
			http.StatusForbidden,
			"ERR_TAILREMOTE_FILE_TRANSFER_DISABLED",
			"TailRemote built-in file transfer is disabled by policy; use the audited File Transfer tab in the Console.",
		)
		return
	}

	isUpgrade := r.Header.Get("Upgrade") != ""
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		writeJSONError(w, http.StatusForbidden, "ERR_CROSS_SITE_VIEWER", "cross-site viewer request rejected")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		ou, parseErr := url.Parse(origin)
		if parseErr != nil || (ou.Scheme != "http" && ou.Scheme != "https") || !strings.EqualFold(ou.Host, r.Host) {
			writeJSONError(w, http.StatusForbidden, "ERR_INVALID_ORIGIN", "cross-origin viewer request rejected")
			return
		}
	}

	if host, _, splitErr := net.SplitHostPort(r.RemoteAddr); splitErr == nil {
		if parsedIP := net.ParseIP(host); parsedIP != nil {
			rl.mu.Lock()
			if route := rl.routes[sessionID]; route != nil && route.ViewerIP == nil {
				route.ViewerIP = parsedIP
			}
			rl.mu.Unlock()
		}
	}

	if !isUpgrade && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	}

	rl.mu.RLock()
	opener := rl.streamOpener
	rl.mu.RUnlock()
	if opener == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ERR_NO_TUNNEL", "relay stream opener unavailable")
		return
	}

	slog.Debug("viewer proxy request",
		"session_id", sessionID,
		"method", r.Method,
		"sub_path", subPath,
		"upgrade", r.Header.Get("Upgrade"),
	)

	stream, err := opener.OpenHTTPStream(sess.MachineID)
	if err != nil {
		slog.Debug("viewer proxy tunnel open failed", "session_id", sessionID, "machine_id", sess.MachineID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_OPEN", "failed to open endpoint stream")
		return
	}
	rl.trackStream(sessionID, stream)
	rl.trackViewerConn(id.SessionID, stream)
	defer func() {
		rl.untrackViewerConn(id.SessionID, stream)
		rl.untrackStream(sessionID, stream)
		_ = stream.Close()
	}()

	// Authenticate upstream requests via TailRemote's tr_direct cookie and Bearer header instead of
	// ?token= in the query string, which causes TailRemote to issue a redirect loop stripping ?token=.
	q := r.URL.Query()
	q.Del("token")

	targetURL := &url.URL{
		Path:     subPath,
		RawQuery: q.Encode(),
	}

	outReq := r.Clone(r.Context())
	outReq.URL = targetURL
	outReq.RequestURI = ""
	outReq.Host = "127.0.0.1:7444"
	outReq.Header = filterViewerRequestHeaders(r.Header, isUpgrade)
	outReq.Header.Set("Authorization", "Bearer "+sess.EphemeralToken)
	outReq.Header.Set("Accept-Encoding", "identity")
	if r.Header.Get("Origin") != "" {
		outReq.Header.Set("Origin", "http://127.0.0.1:7444")
	}
	if r.Header.Get("Referer") != "" {
		outReq.Header.Set("Referer", "http://127.0.0.1:7444"+subPath)
	}
	if !isUpgrade {
		outReq.Header.Set("Connection", "close")
	}
	for _, c := range r.Cookies() {
		if c.Name != "tier2_session" && !strings.EqualFold(c.Name, "tr_direct") {
			outReq.AddCookie(c)
		}
	}
	outReq.AddCookie(&http.Cookie{Name: "tr_direct", Value: sess.EphemeralToken})

	if err := outReq.Write(stream); err != nil {
		slog.Debug("viewer proxy upstream write failed", "session_id", sessionID, "sub_path", subPath, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_WRITE", "failed writing to endpoint stream")
		return
	}

	br := bufio.NewReader(stream)
	resp, err := http.ReadResponse(br, outReq)
	if err != nil {
		slog.Debug("viewer proxy upstream read failed", "session_id", sessionID, "sub_path", subPath, "error", err)
		writeJSONError(w, http.StatusBadGateway, "ERR_TUNNEL_READ", "failed reading from endpoint stream")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusSwitchingProtocols {
		slog.Debug("viewer websocket upgraded", "session_id", sessionID, "sub_path", subPath)
		hj, ok := w.(http.Hijacker)
		if !ok {
			writeJSONError(w, http.StatusInternalServerError, "ERR_HIJACK_UNSUPPORTED", "websocket hijack unsupported")
			return
		}
		clientConn, clientRW, err := hj.Hijack()
		if err != nil {
			return
		}
		rl.trackViewerConn(id.SessionID, clientConn)
		defer func() {
			rl.untrackViewerConn(id.SessionID, clientConn)
			_ = clientConn.Close()
		}()
		if cookies := resp.Header.Values("Set-Cookie"); len(cookies) > 0 {
			resp.Header.Del("Set-Cookie")
			viewerBase := "/viewer/" + sessionID
			for _, v := range cookies {
				cookieName, _, _ := strings.Cut(v, "=")
				if strings.EqualFold(strings.TrimSpace(cookieName), "tr_direct") {
					continue
				}
				resp.Header.Add("Set-Cookie", rewriteViewerSetCookie(v, viewerBase+"/"))
			}
		}
		var stateChanged, stateConnected bool
		var stateCB func(string, bool)
		rl.mu.Lock()
		if route := rl.routes[sessionID]; route != nil {
			route.activeWS++
			stateChanged, stateConnected, stateCB = rl.updateRouteViewerStateLocked(route, time.Now())
		}
		rl.mu.Unlock()
		if stateChanged && stateCB != nil {
			stateCB(sessionID, stateConnected)
		}
		defer func() {
			var ch, conn bool
			var cb func(string, bool)
			rl.mu.Lock()
			if route := rl.routes[sessionID]; route != nil {
				if route.activeWS > 0 {
					route.activeWS--
				}
				ch, conn, cb = rl.updateRouteViewerStateLocked(route, time.Now())
			}
			rl.mu.Unlock()
			if ch && cb != nil {
				cb(sessionID, conn)
			}
		}()
		_ = resp.Write(clientRW)
		_ = clientRW.Flush()
		errCh := make(chan error, 2)
		go func() {
			_, e := io.Copy(stream, clientRW)
			errCh <- e
		}()
		go func() {
			_, e := io.Copy(clientConn, br)
			errCh <- e
		}()
		<-errCh
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "ERR_BODY_READ", "failed reading endpoint response")
		return
	}

	viewerBase := "/viewer/" + sessionID
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	switch {
	case strings.Contains(contentType, "text/html"):
		bodyBytes = rewriteViewerHTML(bodyBytes, viewerBase)
	case strings.Contains(contentType, "manifest+json") || subPath == "/viewer.webmanifest":
		bodyBytes = rewriteViewerManifest(bodyBytes, viewerBase)
	case strings.Contains(contentType, "sdp") || strings.Contains(contentType, "json") || strings.Contains(subPath, "offer") || strings.Contains(subPath, "answer"):
		res := RewriteSDPBodyEx(bodyBytes, contentType, rl.publicUDPIP, rl.publicPort)
		if res.Ufrag != "" || res.ICEPwd != "" {
			rl.BindICEParams(sessionID, res.Ufrag, res.ICEPwd)
			if res.Ufrag != "" {
				_, _ = rl.store.db.ExecContext(r.Context(), "UPDATE sessions SET ice_ufrag = ? WHERE id = ?", res.Ufrag, sessionID)
			}
		}
		if res.TargetPort > 0 {
			if sender, ok := opener.(RelayCommandSender); ok {
				if sendErr := sender.SendCommand(sess.MachineID, protocol.MsgUpdateRelayTarget, "", protocol.UpdateRelayTargetCommand{
					SessionID:   sessionID,
					TailRTCIP:   res.TargetIP,
					TailRTCPort: res.TargetPort,
				}); sendErr != nil {
					slog.Warn("failed sending UPDATE_RELAY_TARGET to agent", "session_id", sessionID, "machine_id", sess.MachineID, "error", sendErr)
				}
			}
			slog.Info("viewer SDP rewritten",
				"session_id", sessionID,
				"tailrtc_ip", res.TargetIP,
				"tailrtc_port", res.TargetPort,
				"public_udp", fmt.Sprintf("%s:%d", rl.publicUDPIP, rl.publicPort),
			)
		}
		if res.Changed {
			bodyBytes = res.Body
		}
	}

	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Content-Encoding") ||
			strings.EqualFold(k, "Content-Security-Policy") || strings.EqualFold(k, "Content-Security-Policy-Report-Only") ||
			strings.EqualFold(k, "X-Frame-Options") {
			continue
		}
		for _, v := range vals {
			if strings.EqualFold(k, "Set-Cookie") {
				cookieName, _, _ := strings.Cut(v, "=")
				if strings.EqualFold(strings.TrimSpace(cookieName), "tr_direct") {
					// Never expose the server-injected ephemeral token cookie to the technician's browser.
					continue
				}
				v = rewriteViewerSetCookie(v, viewerBase+"/")
			} else if strings.EqualFold(k, "Location") {
				v = rewriteViewerLocation(v, viewerBase)
			}
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Security-Policy", buildViewerCSP(r, viewerBase, rl.isIsolatedViewerHost(r.Host)))
	slog.Debug("viewer proxy response",
		"session_id", sessionID,
		"sub_path", subPath,
		"status", resp.StatusCode,
		"content_type", contentType,
		"bytes", len(bodyBytes),
		"location", w.Header().Get("Location"),
	)
	w.Header().Set("Content-Length", strconv.Itoa(len(bodyBytes)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(bodyBytes)
}

var (
	viewerAttrRe    = regexp.MustCompile(`(?i)\b(href|src|action)\s*=\s*(?:"(/[^"]*)"|'(/[^']*)')`)
	viewerHeadTagRe = regexp.MustCompile(`(?i)<head\b[^>]*>`)
)

func prefixViewerPath(rawPath, viewerBase string) string {
	if !strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, "//") {
		return rawPath
	}
	if rawPath == viewerBase || strings.HasPrefix(rawPath, viewerBase+"/") {
		return rawPath
	}
	return viewerBase + rawPath
}

const viewerToolbarCSS = `#dropDock,#dropCursorBadge,#transferStack,#transferQueue,#transferToast{display:none!important;pointer-events:none!important;}` +
	`#t2PamBar{position:fixed;top:8px;right:12px;z-index:2147483647;display:flex;align-items:center;gap:6px;flex-wrap:wrap;max-width:calc(100vw - 24px);padding:5px 8px;border-radius:9px;background:rgba(15,23,42,.92);border:1px solid rgba(148,163,184,.28);box-shadow:0 6px 20px rgba(0,0,0,.45);color:#f1f5f9;font:500 12px/1.25 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;backdrop-filter:blur(6px);user-select:none;}` +
	`#t2PamBar .t2-acct{color:#cbd5e1;font-size:11px;padding:0 4px;max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}` +
	`#t2PamBar button{cursor:pointer;border:1px solid transparent;border-radius:6px;padding:4px 9px;font:600 11.5px/1.2 inherit;color:#fff;background:#2563eb;transition:background .15s;}` +
	`#t2PamBar button:hover:not(:disabled){background:#1d4ed8;}` +
	`#t2PamBar button.t2-sec{background:#334155;border-color:rgba(148,163,184,.28);color:#e2e8f0;}` +
	`#t2PamBar button.t2-sec:hover:not(:disabled){background:#475569;}` +
	`#t2PamBar button.t2-unlock{background:#0f766e;border-color:rgba(45,212,191,.35);color:#fff;}` +
	`#t2PamBar button.t2-unlock:hover:not(:disabled){background:#0d9488;}` +
	`#t2PamBar button:disabled{opacity:.55;cursor:wait;}` +
	`#t2PamMsg{font-size:11px;padding:0 4px;max-width:260px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}` +
	`#t2PamMsg.ok{color:#4ade80;}#t2PamMsg.warn{color:#fbbf24;}#t2PamMsg.err{color:#f87171;}` +
	`#t2PamPop{display:none;position:fixed;top:48px;right:12px;z-index:2147483647;width:270px;padding:10px;border-radius:9px;background:rgba(15,23,42,.97);border:1px solid rgba(148,163,184,.32);box-shadow:0 10px 28px rgba(0,0,0,.55);color:#f1f5f9;font:500 12px/1.35 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}` +
	`#t2PamPop.open{display:block;}` +
	`#t2PamPop label{display:block;font-size:11px;color:#cbd5e1;margin:6px 0 3px;}` +
	`#t2PamPop input{width:100%;box-sizing:border-box;padding:5px 7px;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#f8fafc;font:12px inherit;}` +
	`#t2PamPop .t2-pop-actions{display:flex;justify-content:flex-end;gap:6px;margin-top:9px;}`

const viewerToolbarJS = `function initPamBar(){` +
	`var sid=b.replace(/^\/viewer\//,'');` +
	`if(!sid||!of)return;` +
	`var pendingMode='';var busy=false;var msgTimer=null;` +
	`function el(id){return document.getElementById(id);}` +
	`function setMsg(txt,cls){var m=el('t2PamMsg');if(!m)return;m.textContent=txt||'';m.className=cls||'';if(msgTimer){clearTimeout(msgTimer);msgTimer=null;}if(txt){msgTimer=setTimeout(function(){var m2=el('t2PamMsg');if(m2){m2.textContent='';m2.className='';}},6000);}}` +
	`function setBusy(v){busy=v;['t2BtnSas','t2BtnUnlock','t2BtnPw','t2BtnUp','t2BtnSub'].forEach(function(id){var b0=el(id);if(b0)b0.disabled=v;});}` +
	`function hidePop(){var p=el('t2PamPop');if(p)p.classList.remove('open');var pw=el('t2PamPwd');if(pw)pw.value='';var tp=el('t2PamTotp');if(tp)tp.value='';pendingMode='';}` +
	`function showPop(needPwd,needTotp,hint){var p=el('t2PamPop');if(!p)return;var pr=el('t2PamPwdRow');var tr=el('t2PamTotpRow');if(pr)pr.style.display=needPwd?'block':'none';if(tr)tr.style.display=needTotp?'block':'none';p.classList.add('open');if(hint)setMsg(hint,'warn');var f=needPwd?el('t2PamPwd'):(needTotp?el('t2PamTotp'):null);if(f&&f.focus)f.focus();}` +
	`function refocusStage(){try{if(document.activeElement&&document.activeElement.blur)document.activeElement.blur();var st=el('stage')||el('screen')||document.querySelector('canvas,video');if(st&&st.focus)st.focus();}catch(_){}}` +
	`function sendSAS(){` +
	`if(busy)return;setBusy(true);setMsg('Sending Ctrl+Alt+Del...','');` +
	`of('/api/sessions/'+encodeURIComponent(sid)+'/sas',{method:'POST',credentials:'same-origin'})` +
	`.then(function(r){return r.json().catch(function(){return {};}).then(function(d){return{ok:r.ok,status:r.status,data:d};});})` +
	`.then(function(res){` +
	`setBusy(false);refocusStage();` +
	`if(res.ok){setMsg('Ctrl+Alt+Del sent','ok');return;}` +
	`var msg=(res.data&&res.data.message)||(res.data&&res.data.error)||'Failed sending Ctrl+Alt+Del';` +
	`setMsg(msg,'err');` +
	`}).catch(function(){setBusy(false);setMsg('Network error reaching Console','err');});` +
	`}` +
	`function sendUnlockUser(){` +
	`if(busy)return;setBusy(true);setMsg('Injecting user unlock credential...','');` +
	`of('/api/sessions/'+encodeURIComponent(sid)+'/unlock-user',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:'{}'})` +
	`.then(function(r){return r.json().catch(function(){return {};}).then(function(d){return{ok:r.ok,status:r.status,data:d};});})` +
	`.then(function(res){` +
	`setBusy(false);` +
	`if(res.ok){refocusStage();setMsg('Entered user credentials \u2014 press Enter to sign in','ok');return;}` +
	`var code=(res.data&&res.data.error)||'';var msg=(res.data&&res.data.message)||code||'Unlock injection failed';` +
	`if(code==='ERR_UAC_NOT_ACTIVE'){setMsg('Focus the Windows Lock/Logon password field first','warn');refocusStage();return;}` +
	`if(code==='ERR_NO_UNLOCK_CREDENTIAL'){var ubtn=el('t2BtnUnlock');if(ubtn)ubtn.style.display='none';setMsg('Temporary user unlock credential expired or cleared','warn');return;}` +
	`if(code==='ERR_DIFFERENT_USER_LOGGED_IN'){setMsg('Blocked: another user is signed in','err');return;}` +
	`setMsg(msg,'err');` +
	`}).catch(function(){setBusy(false);setMsg('Network error reaching Console','err');});` +
	`}` +
	`function sendType(mode){` +
	`if(busy)return;setBusy(true);pendingMode=mode||'password_only';` +
	`setMsg('Injecting credentials...','');` +
	`var body={mode:pendingMode};` +
	`var pw=el('t2PamPwd');if(pw&&pw.value)body.pam_password=pw.value;` +
	`var tp=el('t2PamTotp');if(tp&&tp.value)body.totp_code=tp.value;` +
	`of('/api/sessions/'+encodeURIComponent(sid)+'/uac/type',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})` +
	`.then(function(r){return r.json().catch(function(){return {};}).then(function(d){return{ok:r.ok,status:r.status,data:d};});})` +
	`.then(function(res){` +
	`setBusy(false);` +
	`if(res.ok){hidePop();refocusStage();setMsg('Credentials typed \u2014 confirm prompt or press Enter','ok');return;}` +
	`var code=(res.data&&res.data.error)||'';var msg=(res.data&&res.data.message)||code||'Credential injection failed';` +
	`if(code==='ERR_PAM_CREDENTIALS_REQUIRED'){showPop(true,false,'Enter PAM password');return;}` +
	`if(code==='ERR_STEPUP_TOTP_REQUIRED'||code==='ERR_INVALID_TOTP'){showPop(false,true,code==='ERR_INVALID_TOTP'?'Invalid TOTP code':'Enter TOTP code');return;}` +
	`if(code==='ERR_UAC_NOT_ACTIVE'){setMsg('Click the UAC or Windows Lock/Logon password field first','warn');refocusStage();return;}` +
	`setMsg(msg,'err');` +
	`}).catch(function(){setBusy(false);setMsg('Network error reaching Console','err');});` +
	`}` +
	`function stopWin(e){` +
	`var bar=el('t2PamBar');if(!bar||!e.target||!bar.contains(e.target))return;` +
	`e.stopImmediatePropagation();` +
	`if(e.type==='click'){` +
	`var a=e.target.closest?e.target.closest('[data-t2-act]'):null;` +
	`if(a){e.preventDefault();var act=a.getAttribute('data-t2-act');if(act==='sas')sendSAS();else if(act==='unlock')sendUnlockUser();else if(act==='pw')sendType('password_only');else if(act==='up')sendType('username_and_password');else if(act==='submit')sendType(pendingMode||'password_only');else if(act==='cancel')hidePop();}` +
	`}else if(e.type==='keydown'&&e.key==='Enter'&&e.target.tagName==='INPUT'){e.preventDefault();sendType(pendingMode||'password_only');}` +
	`else if(e.type==='keydown'&&e.key==='Escape'){hidePop();}` +
	`}` +
	`['mousedown','mouseup','pointerdown','pointerup','click','dblclick','contextmenu','keydown','keyup','keypress'].forEach(function(ev){window.addEventListener(ev,stopWin,true);});` +
	`function mount(){` +
	`if(!document.body||el('t2PamBar'))return;` +
	`of('/api/sessions/'+encodeURIComponent(sid)+'/viewer-caps',{credentials:'same-origin'})` +
	`.then(function(r){return r.ok?r.json():null;}).catch(function(){return null;})` +
	`.then(function(caps){` +
	`if(!caps||(!caps.can_send_sas&&!caps.can_unlock_user&&!caps.can_inject_pam))return;` +
	`if(el('t2PamBar')||!document.body)return;` +
	`var bar=document.createElement('div');bar.id='t2PamBar';` +
	`if(caps.can_send_sas){` +
	`var bsas=document.createElement('button');bsas.id='t2BtnSas';bsas.type='button';bsas.className='t2-sec';bsas.setAttribute('data-t2-act','sas');bsas.title='Send Ctrl+Alt+Del (Secure Attention Sequence) to lock/logon screen';bsas.textContent='Ctrl+Alt+Del';bar.appendChild(bsas);` +
	`}` +
	`if(caps.can_unlock_user){` +
	`var bul=document.createElement('button');bul.id='t2BtnUnlock';bul.type='button';bul.className='t2-unlock';bul.setAttribute('data-t2-act','unlock');bul.title='Inject temporary unlock credential for '+(caps.unlock_user||'approving user')+' on Windows Lock/Logon screen';bul.textContent='Unlock User';bar.appendChild(bul);` +
	`}` +
	`if(caps.can_inject_pam){` +
	`var acct=document.createElement('span');acct.className='t2-acct';acct.title='Active PAM account';acct.textContent='PAM: '+(caps.pam_account||caps.pam_provider);bar.appendChild(acct);` +
	`var b1=document.createElement('button');b1.id='t2BtnPw';b1.type='button';b1.setAttribute('data-t2-act','pw');b1.title='Type PAM password into focused UAC or Lock/Logon Password field';b1.textContent='Inject Password';bar.appendChild(b1);` +
	`var b2=document.createElement('button');b2.id='t2BtnUp';b2.type='button';b2.className='t2-sec';b2.setAttribute('data-t2-act','up');b2.title='Replace Username field, press Tab, and type PAM password (UAC or LogonUI Other user)';b2.textContent='User + Pass';bar.appendChild(b2);` +
	`}` +
	`var msg=document.createElement('span');msg.id='t2PamMsg';bar.appendChild(msg);` +
	`var pop=document.createElement('div');pop.id='t2PamPop';` +
	`pop.innerHTML='<div id="t2PamPwdRow"><label for="t2PamPwd">PAM Admin Password</label><input id="t2PamPwd" type="password" autocomplete="off"></div><div id="t2PamTotpRow"><label for="t2PamTotp">Step-up TOTP Code</label><input id="t2PamTotp" type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code"></div><div class="t2-pop-actions"><button type="button" class="t2-sec" data-t2-act="cancel">Cancel</button><button id="t2BtnSub" type="button" data-t2-act="submit">Type Now</button></div>';` +
	`bar.appendChild(pop);` +
	`document.body.appendChild(bar);` +
	`});` +
	`}` +
	`if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',mount);}else{mount();}` +
	`}initPamBar();`

func rewriteViewerHTML(htmlBytes []byte, viewerBase string) []byte {
	src := viewerAttrRe.ReplaceAllStringFunc(string(htmlBytes), func(match string) string {
		sub := viewerAttrRe.FindStringSubmatch(match)
		if len(sub) != 4 {
			return match
		}
		attr := sub[1]
		if sub[2] != "" {
			return attr + `="` + prefixViewerPath(sub[2], viewerBase) + `"`
		}
		return attr + `='` + prefixViewerPath(sub[3], viewerBase) + `'`
	})

	baseJSON, _ := json.Marshal(viewerBase)
	boot := `<style>` + viewerToolbarCSS + `</style><script>(function(){var b=` + string(baseJSON) + `;var o=location.origin;function rw(u){if(u&&typeof u==='object'&&'href'in u)u=u.href;if(typeof u!=='string')return u;if(u[0]==='/'&&u[1]!=='/'){return(u===b||u.indexOf(b+'/')===0)?u:b+u;}if(u.indexOf(o+'/')===0){var p=u.slice(o.length);return(p===b||p.indexOf(b+'/')===0)?u:o+b+p;}return u;}var of=window.fetch;if(of)window.fetch=function(i,n){if(typeof Request!=='undefined'&&i instanceof Request){i=new Request(rw(i.url),i);}else if(typeof i==='string'||(typeof URL!=='undefined'&&i instanceof URL)){i=rw(i);}return of.call(this,i,n);};var xo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){var a=[].slice.call(arguments);a[1]=rw(u);return xo.apply(this,a);};var ow=window.WebSocket;if(ow)window.WebSocket=function(u,p){var wu=(u&&typeof u==='object'&&'href'in u)?u.href:u;if(typeof wu==='string'){if(wu[0]==='/'&&wu[1]!=='/'){wu=rw(wu);}else{var wo=o.replace(/^http/,'ws');if(wu.indexOf(wo+'/')===0){var wp=wu.slice(wo.length);if(wp!==b&&wp.indexOf(b+'/')!==0)wu=wo+b+wp;}}}return p!==undefined?new ow(wu,p):new ow(wu);};if(ow)window.WebSocket.prototype=ow.prototype;var hrs=history.replaceState,hps=history.pushState;if(hrs)history.replaceState=function(s,t,u){return hrs.call(this,s,t,u!=null?rw(String(u)):u);};if(hps)history.pushState=function(s,t,u){return hps.call(this,s,t,u!=null?rw(String(u)):u);};function blkDrop(e){var dt=e.dataTransfer;if(dt&&((dt.types&&Array.prototype.indexOf.call(dt.types,'Files')>=0)||(dt.files&&dt.files.length>0))){e.preventDefault();e.stopImmediatePropagation();}}window.addEventListener('dragover',blkDrop,true);window.addEventListener('drop',blkDrop,true);` + viewerToolbarJS + `})();</script>`

	if loc := viewerHeadTagRe.FindStringIndex(src); loc != nil {
		src = src[:loc[1]] + boot + src[loc[1]:]
	} else {
		src = boot + src
	}
	return []byte(src)
}

func rewriteViewerManifest(manifestBytes []byte, viewerBase string) []byte {
	var doc map[string]any
	if err := json.Unmarshal(manifestBytes, &doc); err != nil {
		return manifestBytes
	}
	for _, key := range []string{"id", "start_url", "scope"} {
		if s, ok := doc[key].(string); ok {
			doc[key] = prefixViewerPath(s, viewerBase)
		}
	}
	if icons, ok := doc["icons"].([]any); ok {
		for _, item := range icons {
			if m, ok := item.(map[string]any); ok {
				if src, ok := m["src"].(string); ok {
					m["src"] = prefixViewerPath(src, viewerBase)
				}
			}
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return manifestBytes
	}
	return out
}

func filterViewerRequestHeaders(in http.Header, isUpgrade bool) http.Header {
	allowed := map[string]bool{
		"accept":                   true,
		"accept-language":          true,
		"cache-control":            true,
		"content-type":             true,
		"content-length":           true,
		"if-match":                 true,
		"if-modified-since":        true,
		"if-none-match":            true,
		"if-unmodified-since":      true,
		"pragma":                   true,
		"range":                    true,
		"user-agent":               true,
		"sec-fetch-dest":           true,
		"sec-fetch-mode":           true,
		"sec-fetch-site":           true,
		"sec-websocket-key":        isUpgrade,
		"sec-websocket-version":    isUpgrade,
		"sec-websocket-protocol":   isUpgrade,
		"sec-websocket-extensions": isUpgrade,
		"upgrade":                  isUpgrade,
		"connection":               isUpgrade,
	}
	out := make(http.Header, len(in))
	for k, vals := range in {
		if allowed[strings.ToLower(k)] {
			out[k] = append([]string(nil), vals...)
		}
	}
	return out
}

func buildViewerCSP(r *http.Request, viewerBase string, isolatedHost bool) string {
	scheme := "http"
	wsScheme := "ws"
	if isHTTPSRequest(r) {
		scheme = "https"
		wsScheme = "wss"
	}
	host := r.Host
	origin := scheme + "://" + host
	wsOrigin := wsScheme + "://" + host
	sessionID := strings.TrimPrefix(viewerBase, "/viewer/")
	if isolatedHost {
		return fmt.Sprintf(
			"default-src 'self'; script-src %s%s/ 'unsafe-inline'; style-src %s%s/ 'unsafe-inline'; img-src %s%s/ data: blob:; media-src %s%s/ blob:; font-src %s%s/ data:; connect-src %s%s/ %s%s/; form-action 'none'; frame-src 'none'; child-src 'none'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
			origin, viewerBase,
			origin, viewerBase,
			origin, viewerBase,
			origin, viewerBase,
			origin, viewerBase,
			origin, viewerBase,
			wsOrigin, viewerBase,
		)
	}
	return fmt.Sprintf(
		"default-src 'self'; script-src %s%s/ 'unsafe-inline'; style-src %s%s/ 'unsafe-inline'; img-src %s%s/ data: blob:; media-src %s%s/ blob:; font-src %s%s/ data:; connect-src %s%s/ %s%s/ %s/api/sessions/%s/ %s/api/pam/; form-action 'none'; frame-src 'none'; child-src 'none'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
		origin, viewerBase,
		origin, viewerBase,
		origin, viewerBase,
		origin, viewerBase,
		origin, viewerBase,
		origin, viewerBase,
		wsOrigin, viewerBase,
		origin, sessionID,
		origin,
	)
}

const viewerCookieName = "tier2_viewer"

type viewerLaunchToken struct {
	SessionID     string
	Subject       string
	Role          string
	UserSessionID string
	ExpiresAt     time.Time
	TokenExp      time.Time
}

type viewerCookiePayload struct {
	SessionID     string `json:"sid"`
	Subject       string `json:"sub"`
	Role          string `json:"role"`
	UserSessionID string `json:"usid"`
	ExpiresAt     int64  `json:"exp"`
}

func normalizeHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	if i := strings.IndexByte(h, '/'); i >= 0 {
		h = h[:i]
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(host)
	}
	return h
}

// ConfigureViewerHost sets the dedicated origin hostname for /viewer/ isolation and signing secret.
func (rl *Relay) ConfigureViewerHost(host string, secret []byte) {
	rl.mu.Lock()
	rl.viewerHost = strings.TrimSpace(host)
	if len(secret) >= 32 {
		rl.viewerSecret = append([]byte(nil), secret...)
	}
	rl.mu.Unlock()
}

func (rl *Relay) isIsolatedViewerHost(reqHost string) bool {
	rl.mu.RLock()
	vh := rl.viewerHost
	rl.mu.RUnlock()
	return vh != "" && normalizeHost(vh) == normalizeHost(reqHost)
}

func (rl *Relay) viewerHostAddr() string {
	rl.mu.RLock()
	vh := rl.viewerHost
	rl.mu.RUnlock()
	return strings.TrimSpace(vh)
}

// MintViewerLaunchToken creates a single-use 30s handoff token redirecting an authenticated operator to viewer_public_host.
func (rl *Relay) MintViewerLaunchToken(sessID, subject, role, userSessionID string, sessExpiresAt time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(tok))
	hash := hex.EncodeToString(sum[:])
	now := time.Now().UTC()
	rl.mu.Lock()
	if rl.launchTokens == nil {
		rl.launchTokens = make(map[string]*viewerLaunchToken)
	}
	for k, v := range rl.launchTokens {
		if now.After(v.TokenExp) {
			delete(rl.launchTokens, k)
		}
	}
	rl.launchTokens[hash] = &viewerLaunchToken{
		SessionID:     sessID,
		Subject:       subject,
		Role:          role,
		UserSessionID: userSessionID,
		ExpiresAt:     sessExpiresAt,
		TokenExp:      now.Add(30 * time.Second),
	}
	rl.mu.Unlock()
	return tok, nil
}

// ConsumeViewerLaunchToken atomically consumes a single-use viewer launch token bound to sessID.
func (rl *Relay) ConsumeViewerLaunchToken(tok, sessID string) (*Identity, time.Time, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" || sessID == "" {
		return nil, time.Time{}, false
	}
	sum := sha256.Sum256([]byte(tok))
	hash := hex.EncodeToString(sum[:])
	now := time.Now().UTC()
	rl.mu.Lock()
	entry, ok := rl.launchTokens[hash]
	if ok {
		delete(rl.launchTokens, hash)
	}
	rl.mu.Unlock()
	if !ok || now.After(entry.TokenExp) || now.After(entry.ExpiresAt) || entry.SessionID != sessID {
		return nil, time.Time{}, false
	}
	return &Identity{
		SessionID: entry.UserSessionID,
		Subject:   entry.Subject,
		Role:      entry.Role,
		Provider:  "viewer",
		ExpiresAt: entry.ExpiresAt.Format(time.RFC3339),
	}, entry.ExpiresAt, true
}

func (rl *Relay) viewerSigningKey() []byte {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	if len(rl.viewerSecret) >= 32 {
		return rl.viewerSecret
	}
	return nil
}

func (rl *Relay) issueViewerCookie(w http.ResponseWriter, r *http.Request, sessID string, id *Identity, expiresAt time.Time) error {
	key := rl.viewerSigningKey()
	if len(key) < 32 {
		return errors.New("viewer signing key unavailable")
	}
	raw, err := json.Marshal(viewerCookiePayload{
		SessionID:     sessID,
		Subject:       id.Subject,
		Role:          id.Role,
		UserSessionID: id.SessionID,
		ExpiresAt:     expiresAt.UTC().Unix(),
	})
	if err != nil {
		return err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("t2v:" + enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{
		Name:     viewerCookieName,
		Value:    enc + "." + sig,
		Path:     "/viewer/" + sessID + "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt.UTC(),
	})
	return nil
}

func (rl *Relay) authenticateViewerCookie(r *http.Request, sessID string) (*Identity, bool) {
	key := rl.viewerSigningKey()
	if len(key) < 32 || sessID == "" {
		return nil, false
	}
	c, err := r.Cookie(viewerCookieName)
	if err != nil || c == nil {
		return nil, false
	}
	enc, sigStr, ok := strings.Cut(c.Value, ".")
	if !ok {
		return nil, false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("t2v:" + enc))
	expected := mac.Sum(nil)
	gotSig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil || subtle.ConstantTimeCompare(expected, gotSig) != 1 {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, false
	}
	var p viewerCookiePayload
	if json.Unmarshal(raw, &p) != nil || p.SessionID != sessID || time.Now().UTC().Unix() >= p.ExpiresAt {
		return nil, false
	}
	return &Identity{
		SessionID: p.UserSessionID,
		Subject:   p.Subject,
		Role:      p.Role,
		Provider:  "viewer",
		ExpiresAt: time.Unix(p.ExpiresAt, 0).UTC().Format(time.RFC3339),
	}, true
}

func rewriteViewerLocation(loc, viewerBase string) string {
	trimmed := strings.TrimSpace(loc)
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return prefixViewerPath(trimmed, viewerBase)
	}
	return viewerBase + "/"
}

func rewriteViewerSetCookie(cookieHeader, scopedPath string) string {
	parts := strings.Split(cookieHeader, ";")
	if len(parts) == 0 {
		return cookieHeader
	}
	kept := make([]string, 0, len(parts)+1)
	kept = append(kept, strings.TrimSpace(parts[0]))
	for _, attr := range parts[1:] {
		trimmed := strings.TrimSpace(attr)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "path=") || strings.HasPrefix(lower, "domain=") {
			continue
		}
		kept = append(kept, trimmed)
	}
	kept = append(kept, "Path="+scopedPath)
	return strings.Join(kept, "; ")
}

func (rl *Relay) lookupViewerSession(ctx context.Context, sessionID string) (Session, error) {
	rl.mu.RLock()
	route, ok := rl.routes[sessionID]
	rl.mu.RUnlock()

	var sess Session
	var grantID, token, hmacKey, ufrag sql.NullString
	var viewerConnected sql.NullInt64
	var endedAt sql.NullTime
	var endReason sql.NullString
	err := rl.store.db.QueryRowContext(ctx, `
		SELECT id, machine_id, technician_id, technician_name, auth_provider, ticket_ref,
			session_mode, unattended_grant_id, consent_status, status, viewer_connected, ephemeral_token,
			relay_hmac_key, ice_ufrag, started_at, expires_at, ended_at, end_reason
		FROM sessions WHERE id = ?`, sessionID).Scan(
		&sess.ID, &sess.MachineID, &sess.TechnicianID, &sess.TechnicianName, &sess.AuthProvider, &sess.TicketRef,
		&sess.SessionMode, &grantID, &sess.ConsentStatus, &sess.Status, &viewerConnected, &token,
		&hmacKey, &ufrag, &sess.StartedAt, &sess.ExpiresAt, &endedAt, &endReason,
	)
	if err != nil {
		return Session{}, err
	}
	sess.ViewerConnected = viewerConnected.Valid && viewerConnected.Int64 != 0
	sess.UnattendedGrantID = grantID.String
	sess.EphemeralToken = token.String
	sess.RelayHMACKey = hmacKey.String
	sess.ICEUfrag = ufrag.String
	if endedAt.Valid {
		t := endedAt.Time.UTC()
		sess.EndedAt = &t
	}
	sess.EndReason = endReason.String
	if ok && sess.EphemeralToken == "" {
		sess.EphemeralToken = route.EphemeralToken
	}
	return sess, nil
}

var (
	iceUfragRe  = regexp.MustCompile(`(?m)^a=ice-ufrag:([^\r\n]+)`)
	icePwdRe    = regexp.MustCompile(`(?m)^a=ice-pwd:([^\r\n]+)`)
	candidateRe = regexp.MustCompile(`(?im)^(a=candidate:\S+\s+\d+\s+udp\s+\d+\s+)(\S+)(\s+)(\d+)(\s+typ\s+.*)$`)
	connAddrRe  = regexp.MustCompile(`(?m)^(c=IN IP4\s+)\S+`)
)

// SDPRewriteResult holds the rewritten SDP body and metadata extracted from TailRemote's SDP Answer.
type SDPRewriteResult struct {
	Body       []byte
	Ufrag      string
	ICEPwd     string
	TargetIP   string
	TargetPort int
	Changed    bool
}

// RewriteSDPBody rewrites WebRTC SDP Answer candidates and connection lines to publicUDPIP:publicPort
// and extracts the TailRemote ice-ufrag when present.
func RewriteSDPBody(body []byte, contentType, publicUDPIP string, publicPort int) ([]byte, string, bool) {
	res := RewriteSDPBodyEx(body, contentType, publicUDPIP, publicPort)
	return res.Body, res.Ufrag, res.Changed
}

// RewriteSDPBodyEx rewrites WebRTC SDP Answer candidates and connection lines to publicUDPIP:publicPort
// and extracts both the TailRemote ice-ufrag and its actual local UDP IP/port target.
func RewriteSDPBodyEx(body []byte, contentType, publicUDPIP string, publicPort int) SDPRewriteResult {
	if publicUDPIP == "" || publicPort <= 0 {
		return SDPRewriteResult{Body: body}
	}
	portStr := strconv.Itoa(publicPort)

	if strings.Contains(contentType, "json") || (len(bytes.TrimSpace(body)) > 0 && bytes.TrimSpace(body)[0] == '{') {
		var obj map[string]any
		if err := json.Unmarshal(body, &obj); err == nil {
			if rawSDP, ok := obj["sdp"].(string); ok && rawSDP != "" {
				rewrittenSDP, ufrag, icePwd, targetIP, targetPort := rewriteRawSDP(rawSDP, publicUDPIP, portStr)
				obj["sdp"] = rewrittenSDP
				out, err := json.Marshal(obj)
				if err == nil {
					return SDPRewriteResult{
						Body:       out,
						Ufrag:      ufrag,
						ICEPwd:     icePwd,
						TargetIP:   targetIP,
						TargetPort: targetPort,
						Changed:    true,
					}
				}
			}
		}
	}

	text := string(body)
	if strings.Contains(text, "a=ice-ufrag:") || strings.Contains(text, "a=candidate:") {
		rewritten, ufrag, icePwd, targetIP, targetPort := rewriteRawSDP(text, publicUDPIP, portStr)
		return SDPRewriteResult{
			Body:       []byte(rewritten),
			Ufrag:      ufrag,
			ICEPwd:     icePwd,
			TargetIP:   targetIP,
			TargetPort: targetPort,
			Changed:    true,
		}
	}
	return SDPRewriteResult{Body: body}
}

func rewriteRawSDP(sdp, publicIP, portStr string) (rewritten, ufrag, icePwd, targetIP string, targetPort int) {
	if m := iceUfragRe.FindStringSubmatch(sdp); len(m) == 2 {
		ufrag = strings.TrimSpace(m[1])
	}
	if m := icePwdRe.FindStringSubmatch(sdp); len(m) == 2 {
		icePwd = strings.TrimSpace(m[1])
	}
	// Strip TCP, IPv6, and duplicate UDP candidates so browsers exclusively use the multiplexed UDP 3478 socket.
	lines := strings.Split(strings.ReplaceAll(sdp, "\r\n", "\n"), "\n")
	filtered := make([]string, 0, len(lines))
	emittedUDP := false
	for _, line := range lines {
		if strings.HasPrefix(line, "m=") {
			emittedUDP = false
		}
		if strings.HasPrefix(line, "a=candidate:") {
			if strings.Contains(strings.ToLower(line), " tcp ") {
				continue
			}
			if m := candidateRe.FindStringSubmatch(line); len(m) == 6 {
				candIP := m[2]
				if strings.Contains(candIP, ":") {
					continue
				}
				ip := net.ParseIP(candIP)
				if ip == nil || ip.To4() == nil {
					continue
				}
				portNum, err := strconv.Atoi(m[4])
				if err == nil && portNum > 0 && portNum <= 65535 {
					if targetPort == 0 || candIP == "127.0.0.1" {
						targetIP = candIP
						targetPort = portNum
					}
				}
				if emittedUDP {
					continue
				}
				emittedUDP = true
				line = m[1] + publicIP + m[3] + portStr + m[5]
			}
		}
		line = connAddrRe.ReplaceAllString(line, "${1}"+publicIP)
		filtered = append(filtered, line)
	}
	return strings.Join(filtered, "\r\n"), ufrag, icePwd, targetIP, targetPort
}

func copyUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	ipCopy := make(net.IP, len(a.IP))
	copy(ipCopy, a.IP)
	return &net.UDPAddr{
		IP:   ipCopy,
		Port: a.Port,
		Zone: a.Zone,
	}
}

// ConstantTimeTokenMatch compares two tokens safely.
func ConstantTimeTokenMatch(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
