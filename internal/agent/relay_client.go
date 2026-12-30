package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tier2-support/internal/protocol"
)

const viewerMediaIdleTimeout = 4 * time.Second

// RelayClient splices Console yamux HTTP streams to 127.0.0.1:7444
// and forwards WebRTC DTLS-SRTP media over a single outbound UDP 3478 socket.
type RelayClient struct {
	mu             sync.Mutex
	activeCancel   context.CancelFunc
	activeSessID   string
	primaryTarget  *net.UDPAddr
	fallbackTarget *net.UDPAddr
	lockedTarget   *net.UDPAddr

	activeWS        atomic.Int32
	lastMediaNano   atomic.Int64
	outboundSeq     atomic.Uint64
	expectedBinPath string
	activeHMACKey   []byte
}

// SetExpectedTailRemotePath configures the verified tailremote.exe image path used to validate UDP relay targets.
func (r *RelayClient) SetExpectedTailRemotePath(binPath string) {
	r.mu.Lock()
	r.expectedBinPath = strings.TrimSpace(binPath)
	r.mu.Unlock()
}

// NewRelayClient creates a RelayClient.
func NewRelayClient() *RelayClient {
	return &RelayClient{}
}

// HasActiveRelay reports whether a UDP TailRTC media relay is currently running.
func (r *RelayClient) HasActiveRelay() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.activeSessID != ""
}

// HasActiveViewer reports whether a TailRemote browser viewer is actively connected
// (an open upgraded WebSocket stream or recent TailRTC UDP media traffic).
func (r *RelayClient) HasActiveViewer() bool {
	if r == nil {
		return false
	}
	if r.activeWS.Load() > 0 {
		return true
	}
	last := r.lastMediaNano.Load()
	return last > 0 && time.Since(time.Unix(0, last)) < viewerMediaIdleTimeout
}

type closeWriter interface {
	CloseWrite() error
}

type udpConsoleConn interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
}

type udpLocalConn interface {
	ReadFromUDP([]byte) (int, *net.UDPAddr, error)
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
	Close() error
}

// SpliceLoopbackHTTP connects a Console yamux stream exclusively to 127.0.0.1:7444.
func (r *RelayClient) SpliceLoopbackHTTP(stream net.Conn) {
	defer func() { _ = stream.Close() }()
	if err := ValidateLoopbackOnlyAddress(TailRemoteLoopbackAddr); err != nil {
		return
	}
	r.mu.Lock()
	expectedBin := r.expectedBinPath
	r.mu.Unlock()
	if err := verifyLoopbackTCPOwner(7444, expectedBin); err != nil {
		slog.Warn("refusing loopback HTTP splice; TCP 7444 owner verification failed", "error", err)
		return
	}
	localConn, err := net.DialTimeout("tcp", TailRemoteLoopbackAddr, 5*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = localConn.Close() }()

	r.spliceWithWSTracking(stream, localConn)
}

func (r *RelayClient) spliceWithWSTracking(stream, localConn net.Conn) {
	var wsTracked atomic.Bool
	defer func() {
		if wsTracked.Load() {
			r.activeWS.Add(-1)
		}
	}()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(localConn, stream)
		if cw, ok := localConn.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = localConn.Close()
		}
		done <- struct{}{}
	}()
	go func() {
		var first [64]byte
		n, readErr := localConn.Read(first[:])
		if n > 0 {
			head := first[:n]
			if bytes.HasPrefix(head, []byte("HTTP/1.1 101")) || bytes.HasPrefix(head, []byte("HTTP/1.0 101")) {
				if wsTracked.CompareAndSwap(false, true) {
					r.activeWS.Add(1)
				}
			}
			for len(head) > 0 {
				wn, wErr := stream.Write(head)
				if wErr != nil {
					readErr = wErr
					break
				}
				head = head[wn:]
			}
		}
		if readErr == nil {
			_, _ = io.Copy(stream, localConn)
		}
		if cw, ok := stream.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = stream.Close()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// StartUDPRelay opens outbound UDP to consoleUDPAddr and bridges T2SP frames to 127.0.0.1:<tailRTCPort>.
func (r *RelayClient) StartUDPRelay(parent context.Context, sessionID, hmacKeyHex, consoleUDPAddr string, tailRTCPort int) error {
	if tailRTCPort < 1024 || tailRTCPort > 65535 {
		return fmt.Errorf("invalid TailRTC UDP port %d", tailRTCPort)
	}
	localTarget := fmt.Sprintf("%s:%d", TailRemoteLoopbackHost, tailRTCPort)
	if err := ValidateLoopbackOnlyAddress(localTarget); err != nil {
		return err
	}
	uuidBytes, err := protocol.ParseUUIDBytes(sessionID)
	if err != nil {
		return err
	}
	hmacKey := []byte(hmacKeyHex)
	defer clear(hmacKey)

	remoteUDP, err := net.ResolveUDPAddr("udp", consoleUDPAddr)
	if err != nil {
		return fmt.Errorf("resolving console udp_relay %q: %w", consoleUDPAddr, err)
	}
	localUDP, err := net.ResolveUDPAddr("udp4", localTarget)
	if err != nil {
		return fmt.Errorf("resolving loopback tailrtc %q: %w", localTarget, err)
	}
	r.mu.Lock()
	expectedBin := r.expectedBinPath
	r.mu.Unlock()
	if err := verifyLoopbackUDPOwner(localUDP.IP, tailRTCPort, expectedBin); err != nil {
		return fmt.Errorf("initial TailRTC UDP target port %d rejected: %w", tailRTCPort, err)
	}

	consoleConn, err := net.DialUDP("udp", nil, remoteUDP)
	if err != nil {
		return fmt.Errorf("dialing console UDP relay: %w", err)
	}
	localConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = consoleConn.Close()
		return fmt.Errorf("binding local TailRTC UDP socket: %w", err)
	}

	slog.Debug("agent UDP relay started", "session_id", sessionID, "console_udp", consoleUDPAddr, "initial_port", tailRTCPort)
	r.startUDPRelayWithConns(parent, sessionID, uuidBytes, hmacKey, consoleConn, localConn, localUDP)
	return nil
}

func (r *RelayClient) startUDPRelayWithConns(
	parent context.Context,
	sessionID string,
	uuidBytes [16]byte,
	hmacKey []byte,
	consoleConn udpConsoleConn,
	localConn udpLocalConn,
	initialTarget *net.UDPAddr,
) {
	r.StopUDPRelay()
	r.lastMediaNano.Store(0)
	r.outboundSeq.Store(0)
	var inboundReplay protocol.ReplayWindow
	ctx, cancel := context.WithCancel(parent)
	keyCopy := append([]byte(nil), hmacKey...)
	r.mu.Lock()
	r.activeCancel = cancel
	r.activeSessID = sessionID
	r.activeHMACKey = keyCopy
	r.primaryTarget = initialTarget
	r.fallbackTarget = nil
	r.lockedTarget = nil
	r.mu.Unlock()

	getKey := func() []byte {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.activeSessID != sessionID || len(r.activeHMACKey) == 0 {
			return nil
		}
		return append([]byte(nil), r.activeHMACKey...)
	}

	sendRegister := func() {
		k := getKey()
		if len(k) == 0 {
			return
		}
		defer clear(k)
		pkt := protocol.EncodeUDPFrame(protocol.FrameTypeRegister, uuidBytes, k, protocol.EncodeRegisterPayload(time.Now().UTC()))
		_, _ = consoleConn.Write(pkt)
	}
	sendRegister()

	go func() {
		<-ctx.Done()
		_ = consoleConn.Close()
		_ = localConn.Close()
		r.mu.Lock()
		if r.activeSessID == sessionID {
			clear(r.activeHMACKey)
			r.activeHMACKey = nil
			r.activeSessID = ""
			r.activeCancel = nil
			r.primaryTarget = nil
			r.fallbackTarget = nil
			r.lockedTarget = nil
		}
		r.mu.Unlock()
	}()

	// Keep stateful firewall pinhole open every 15s.
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sendRegister()
			}
		}
	}()

	// Console UDP -> verify T2SP HMAC -> unwrap -> local TailRTC UDP target.
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, err := consoleConn.Read(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			frame, err := protocol.DecodeUDPFrame(buf[:n])
			if err != nil || frame.SessionUUID != uuidBytes || frame.Type != protocol.FrameTypeMediaC2A {
				continue
			}
			k := getKey()
			if len(k) == 0 {
				continue
			}
			vErr := frame.VerifyHMAC(k)
			clear(k)
			if vErr != nil {
				continue
			}
			seq, media, dErr := protocol.DecodeMediaPayload(frame.Payload)
			if dErr != nil || len(media) == 0 || len(media) > protocol.MaxUDPMediaPayloadBytes || !inboundReplay.Accept(seq) {
				continue
			}
			r.lastMediaNano.Store(time.Now().UnixNano())
			r.mu.Lock()
			locked := r.lockedTarget
			primary := r.primaryTarget
			fallback := r.fallbackTarget
			r.mu.Unlock()

			if locked != nil {
				_, _ = localConn.WriteToUDP(media, locked)
			} else {
				if primary != nil {
					_, _ = localConn.WriteToUDP(media, primary)
				}
				if fallback != nil {
					_, _ = localConn.WriteToUDP(media, fallback)
				}
			}
		}
	}()

	// Local TailRTC UDP -> wrap T2SP FrameTypeMedia -> Console UDP.
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, srcAddr, err := localConn.ReadFromUDP(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			if n == 0 || n > protocol.MaxUDPMediaPayloadBytes || srcAddr == nil {
				continue
			}

			var newlyLocked string
			r.mu.Lock()
			active := r.activeSessID == sessionID
			primary := r.primaryTarget
			fallback := r.fallbackTarget
			locked := r.lockedTarget
			allowed := false
			switch {
			case !active:
				allowed = false
			case locked != nil:
				allowed = srcAddr.IP.Equal(locked.IP) && srcAddr.Port == locked.Port
			case primary != nil && srcAddr.IP.Equal(primary.IP) && srcAddr.Port == primary.Port:
				allowed = true
				r.lockedTarget = &net.UDPAddr{IP: append(net.IP(nil), srcAddr.IP...), Port: srcAddr.Port, Zone: srcAddr.Zone}
				newlyLocked = r.lockedTarget.String()
			case fallback != nil && srcAddr.IP.Equal(fallback.IP) && srcAddr.Port == fallback.Port:
				allowed = true
				r.lockedTarget = &net.UDPAddr{IP: append(net.IP(nil), srcAddr.IP...), Port: srcAddr.Port, Zone: srcAddr.Zone}
				newlyLocked = r.lockedTarget.String()
			}
			r.mu.Unlock()
			if !allowed {
				continue
			}
			if newlyLocked != "" {
				slog.Debug("agent UDP relay locked local target", "session_id", sessionID, "locked_target", newlyLocked)
			}
			r.lastMediaNano.Store(time.Now().UnixNano())

			k := getKey()
			if len(k) == 0 {
				continue
			}
			seq := r.outboundSeq.Add(1)
			wrapped := protocol.EncodeMediaPayload(seq, buf[:n])
			framed := protocol.EncodeUDPFrame(protocol.FrameTypeMedia, uuidBytes, k, wrapped)
			clear(k)
			_, _ = consoleConn.Write(framed)
		}
	}()
}

// UpdateUDPRelayTarget retargets the local TailRTC UDP forwarder to the real ephemeral port learned from SDP.
func (r *RelayClient) UpdateUDPRelayTarget(sessionID, targetIP string, targetPort int) error {
	if targetPort < 1024 || targetPort > 65535 {
		return fmt.Errorf("invalid TailRTC UDP port %d", targetPort)
	}
	loopbackTarget := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: targetPort}
	r.mu.Lock()
	expectedBin := r.expectedBinPath
	r.mu.Unlock()
	if err := verifyLoopbackUDPOwner(loopbackTarget.IP, targetPort, expectedBin); err != nil {
		return fmt.Errorf("TailRTC UDP target port %d rejected: %w", targetPort, err)
	}
	var altTarget *net.UDPAddr
	if cleanIP := strings.TrimSpace(targetIP); cleanIP != "" && cleanIP != TailRemoteLoopbackHost && isLocalInterfaceIPv4(cleanIP) {
		if ip := net.ParseIP(cleanIP); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				altTarget = &net.UDPAddr{IP: append(net.IP(nil), ip4...), Port: targetPort}
			}
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.activeSessID == "" || (sessionID != "" && r.activeSessID != sessionID) {
		return fmt.Errorf("no matching active relay session %q", sessionID)
	}
	r.primaryTarget = loopbackTarget
	r.fallbackTarget = altTarget
	r.lockedTarget = nil
	fallbackAddr := ""
	if altTarget != nil {
		fallbackAddr = altTarget.String()
	}
	slog.Debug("agent UDP relay retargeted", "session_id", sessionID, "primary_target", loopbackTarget.String(), "fallback_target", fallbackAddr)
	return nil
}

// StopUDPRelay tears down any active UDP media tunnel.
func (r *RelayClient) StopUDPRelay() {
	r.lastMediaNano.Store(0)
	r.mu.Lock()
	cancel := r.activeCancel
	clear(r.activeHMACKey)
	r.activeHMACKey = nil
	r.activeCancel = nil
	r.activeSessID = ""
	r.primaryTarget = nil
	r.fallbackTarget = nil
	r.lockedTarget = nil
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func isLocalInterfaceIPv4(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok {
			if local4 := ipNet.IP.To4(); local4 != nil && local4.Equal(ip4) {
				return true
			}
		}
	}
	return false
}
