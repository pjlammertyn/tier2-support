package agent

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"tier2-support/internal/protocol"
)

type fakeConsoleConn struct {
	rxCh    chan []byte
	txCh    chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newFakeConsoleConn() *fakeConsoleConn {
	return &fakeConsoleConn{
		rxCh:   make(chan []byte, 8),
		txCh:   make(chan []byte, 8),
		closed: make(chan struct{}),
	}
}

func (f *fakeConsoleConn) Read(b []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, net.ErrClosed
	case pkt := <-f.rxCh:
		return copy(b, pkt), nil
	}
}

func (f *fakeConsoleConn) Write(b []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, net.ErrClosed
	default:
		cp := append([]byte(nil), b...)
		f.txCh <- cp
		return len(b), nil
	}
}

func (f *fakeConsoleConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

type udpStubPkt struct {
	data []byte
	addr *net.UDPAddr
}

type fakeLocalConn struct {
	rxCh   chan udpStubPkt
	txCh   chan udpStubPkt
	closed chan struct{}
	once   sync.Once
}

func newFakeLocalConn() *fakeLocalConn {
	return &fakeLocalConn{
		rxCh:   make(chan udpStubPkt, 8),
		txCh:   make(chan udpStubPkt, 8),
		closed: make(chan struct{}),
	}
}

func (f *fakeLocalConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	select {
	case <-f.closed:
		return 0, nil, net.ErrClosed
	case pkt := <-f.rxCh:
		return copy(b, pkt.data), pkt.addr, nil
	}
}

func (f *fakeLocalConn) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	select {
	case <-f.closed:
		return 0, net.ErrClosed
	default:
		cp := append([]byte(nil), b...)
		f.txCh <- udpStubPkt{data: cp, addr: addr}
		return len(b), nil
	}
}

func (f *fakeLocalConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func TestRelayClientDynamicTargetRetargeting(t *testing.T) {
	sessID := protocol.NewUUID()
	uuidBytes, _ := protocol.ParseUUIDBytes(sessID)
	hmacKey := "00112233445566778899aabbccddeeff"

	consoleConn := newFakeConsoleConn()
	localConn := newFakeLocalConn()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rc := NewRelayClient()
	rc.startUDPRelayWithConns(ctx, sessID, uuidBytes, []byte(hmacKey), consoleConn, localConn, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7445})
	if !rc.HasActiveRelay() {
		t.Fatal("expected HasActiveRelay() true after start")
	}

	// 1. Initial FrameTypeRegister packet arrives on consoleConn with valid HMAC.
	select {
	case regBytes := <-consoleConn.txCh:
		regFrame, err := protocol.DecodeUDPFrame(regBytes)
		if err != nil || regFrame.Type != protocol.FrameTypeRegister {
			t.Fatalf("expected FrameTypeRegister, got %+v err=%v", regFrame, err)
		}
		if err := regFrame.VerifyHMAC([]byte(hmacKey)); err != nil {
			t.Fatalf("register HMAC verify failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial FrameTypeRegister")
	}

	// 2. Non-local fallback IP must be ignored; loopback target must update cleanly.
	const realPort = 58210
	if err := rc.UpdateUDPRelayTarget(sessID, "8.8.8.8", realPort); err != nil {
		t.Fatalf("UpdateUDPRelayTarget(non-local fallback): %v", err)
	}
	rc.mu.Lock()
	if rc.fallbackTarget != nil {
		t.Fatalf("expected non-local IP 8.8.8.8 rejected for fallbackTarget, got %v", rc.fallbackTarget)
	}
	rc.mu.Unlock()

	if err := rc.UpdateUDPRelayTarget(sessID, "127.0.0.1", realPort); err != nil {
		t.Fatalf("UpdateUDPRelayTarget(loopback): %v", err)
	}

	// 3. Incoming FrameTypeMediaC2A from console is verified (seq + HMAC) and routed to 127.0.0.1:58210.
	// Cross-direction reflected FrameTypeMedia must be rejected.
	browserPayload := []byte("stun-binding-request")
	consoleConn.rxCh <- protocol.EncodeUDPFrame(protocol.FrameTypeMedia, uuidBytes, []byte(hmacKey), protocol.EncodeMediaPayload(999, browserPayload))
	select {
	case reflected := <-localConn.txCh:
		t.Fatalf("expected cross-direction reflected FrameTypeMedia dropped, got addr=%v data=%q", reflected.addr, reflected.data)
	case <-time.After(50 * time.Millisecond):
	}
	consoleConn.rxCh <- protocol.EncodeUDPFrame(protocol.FrameTypeMediaC2A, uuidBytes, []byte(hmacKey), protocol.EncodeMediaPayload(1, browserPayload))

	select {
	case out := <-localConn.txCh:
		if out.addr.String() != "127.0.0.1:58210" || !bytes.Equal(out.data, browserPayload) {
			t.Fatalf("unexpected local forwarded packet: addr=%v data=%q", out.addr, out.data)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for forwarded packet to retargeted TailRTC port")
	}

	// Replayed sequence number must be dropped.
	consoleConn.rxCh <- protocol.EncodeUDPFrame(protocol.FrameTypeMediaC2A, uuidBytes, []byte(hmacKey), protocol.EncodeMediaPayload(1, browserPayload))
	select {
	case dup := <-localConn.txCh:
		t.Fatalf("expected replayed packet dropped, got addr=%v data=%q", dup.addr, dup.data)
	case <-time.After(50 * time.Millisecond):
	}

	// 4. Unauthorized source packet on localConn is dropped; genuine reply locks source and wraps to consoleConn.
	localConn.rxCh <- udpStubPkt{
		data: []byte("spoofed"),
		addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 9999},
	}
	replyPayload := []byte("stun-binding-response")
	localConn.rxCh <- udpStubPkt{
		data: replyPayload,
		addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: realPort},
	}

	select {
	case wrapped := <-consoleConn.txCh:
		replyFrame, err := protocol.DecodeUDPFrame(wrapped)
		if err != nil || replyFrame.Type != protocol.FrameTypeMedia {
			t.Fatalf("expected FrameTypeMedia reply, got %+v err=%v", replyFrame, err)
		}
		if err := replyFrame.VerifyHMAC([]byte(hmacKey)); err != nil {
			t.Fatalf("reply HMAC verify failed: %v", err)
		}
		seq, media, err := protocol.DecodeMediaPayload(replyFrame.Payload)
		if err != nil || seq != 1 || !bytes.Equal(media, replyPayload) {
			t.Fatalf("reply payload mismatch: seq=%d media=%q err=%v want=%q", seq, media, err, replyPayload)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for wrapped TailRTC reply on consoleConn")
	}

	rc.mu.Lock()
	locked := rc.lockedTarget
	rc.mu.Unlock()
	if locked == nil || locked.String() != "127.0.0.1:58210" {
		t.Fatalf("expected lockedTarget=127.0.0.1:58210 after reply, got %v", locked)
	}

	// 5. StopUDPRelay closes both sockets and clears HasActiveRelay.
	rc.StopUDPRelay()
	if rc.HasActiveRelay() {
		t.Fatal("expected HasActiveRelay() false after StopUDPRelay")
	}
}

func TestRelayClient_HasActiveViewerTracksWebSocketAndMedia(t *testing.T) {
	rc := NewRelayClient()
	if rc.HasActiveViewer() {
		t.Fatal("expected HasActiveViewer() false initially")
	}

	// 1. Upgraded 101 WebSocket stream marks viewer connected until stream closes.
	s1, s2 := net.Pipe()
	l1, l2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rc.spliceWithWSTracking(s2, l2)
	}()

	if _, err := l1.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")); err != nil {
		t.Fatalf("write 101: %v", err)
	}
	buf := make([]byte, 128)
	if _, err := s1.Read(buf); err != nil {
		t.Fatalf("read 101: %v", err)
	}
	if !rc.HasActiveViewer() {
		t.Fatal("expected HasActiveViewer() true while 101 WebSocket splice is open")
	}
	_ = s1.Close()
	_ = l1.Close()
	<-done
	if rc.HasActiveViewer() {
		t.Fatal("expected HasActiveViewer() false after 101 WebSocket closes")
	}

	// 2. Non-101 HTTP 200 stream does not increment activeWS.
	s3, s4 := net.Pipe()
	l3, l4 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		rc.spliceWithWSTracking(s4, l4)
	}()
	if _, err := l3.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")); err != nil {
		t.Fatalf("write 200: %v", err)
	}
	if _, err := s3.Read(buf); err != nil {
		t.Fatalf("read 200: %v", err)
	}
	if rc.HasActiveViewer() {
		t.Fatal("expected HasActiveViewer() false for normal HTTP 200 response")
	}
	_ = s3.Close()
	_ = l3.Close()
	<-done2

	// 3. Recent UDP media timestamp enables HasActiveViewer and clears on expiry or StopUDPRelay.
	rc.lastMediaNano.Store(time.Now().UnixNano())
	if !rc.HasActiveViewer() {
		t.Fatal("expected HasActiveViewer() true with recent media timestamp")
	}
	rc.lastMediaNano.Store(time.Now().Add(-viewerMediaIdleTimeout - time.Second).UnixNano())
	if rc.HasActiveViewer() {
		t.Fatal("expected HasActiveViewer() false after media idle timeout")
	}
	rc.lastMediaNano.Store(time.Now().UnixNano())
	rc.StopUDPRelay()
	if rc.HasActiveViewer() {
		t.Fatal("expected HasActiveViewer() false after StopUDPRelay")
	}
}
