package protocol

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"testing"
	"time"
)

func TestUDPFrameRoundTripAndHMAC(t *testing.T) {
	sessionID := NewUUID()
	uuidBytes, err := ParseUUIDBytes(sessionID)
	if err != nil {
		t.Fatalf("ParseUUIDBytes: %v", err)
	}
	if got := FormatUUIDBytes(uuidBytes); got != sessionID {
		t.Fatalf("FormatUUIDBytes mismatch: got %q, want %q", got, sessionID)
	}

	key := []byte("0123456789abcdef0123456789abcdef")
	now := time.Now().UTC().Truncate(time.Nanosecond)
	regPayload := EncodeRegisterPayload(now)

	raw := EncodeUDPFrame(FrameTypeRegister, uuidBytes, key, regPayload)
	if !IsT2SPFrame(raw) {
		t.Fatal("expected IsT2SPFrame to return true")
	}

	frame, err := DecodeUDPFrame(raw)
	if err != nil {
		t.Fatalf("DecodeUDPFrame: %v", err)
	}
	if err := frame.VerifyHMAC(key); err != nil {
		t.Fatalf("VerifyHMAC: %v", err)
	}

	ts, err := DecodeRegisterTimestamp(frame.Payload)
	if err != nil {
		t.Fatalf("DecodeRegisterTimestamp: %v", err)
	}
	if !ts.Equal(now) {
		t.Fatalf("timestamp mismatch: got %v, want %v", ts, now)
	}

	// Tampering with payload must fail HMAC verification.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0xff
	tamperedFrame, err := DecodeUDPFrame(tampered)
	if err != nil {
		t.Fatalf("DecodeUDPFrame on tampered: %v", err)
	}
	if err := tamperedFrame.VerifyHMAC(key); err == nil {
		t.Fatal("expected HMAC verification failure on tampered payload")
	}
}

func TestExtractSTUNUsername(t *testing.T) {
	username := []byte("tailUfrag:browserUfrag")
	pad := (4 - len(username)%4) % 4
	attrLen := 4 + len(username) + pad

	pkt := make([]byte, stunMinHeaderSize+attrLen)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(pkt[2:4], uint16(attrLen))
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	binary.BigEndian.PutUint16(pkt[20:22], stunAttrUsername)
	binary.BigEndian.PutUint16(pkt[22:24], uint16(len(username)))
	copy(pkt[24:], username)

	localUfrag, remoteUfrag, ok := ExtractSTUNUsername(pkt)
	if !ok {
		t.Fatal("expected ExtractSTUNUsername to succeed")
	}
	if localUfrag != "tailUfrag" || remoteUfrag != "browserUfrag" {
		t.Fatalf("unexpected ufrags: local=%q remote=%q", localUfrag, remoteUfrag)
	}
}

func TestEnvelopeFrameIO(t *testing.T) {
	env, err := NewEnvelope(MsgStartSession, "req-1", StartSessionCommand{
		SessionID:   "sess-1",
		SessionMode: SessionModeAttended,
		TicketRef:   "INC-100",
	})
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}

	var buf bytes.Buffer
	if err := WriteFrame(&buf, env); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if got.Type != MsgStartSession || got.RequestID != "req-1" {
		t.Fatalf("unexpected envelope: %+v", got)
	}
	var cmd StartSessionCommand
	if err := got.DecodePayload(&cmd); err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if cmd.TicketRef != "INC-100" || cmd.SessionMode != SessionModeAttended {
		t.Fatalf("unexpected decoded command: %+v", cmd)
	}
}

func TestMediaPayloadAndReplayWindow(t *testing.T) {
	wrapped := EncodeMediaPayload(42, []byte("rtp-bytes"))
	seq, media, err := DecodeMediaPayload(wrapped)
	if err != nil {
		t.Fatalf("DecodeMediaPayload: %v", err)
	}
	if seq != 42 || string(media) != "rtp-bytes" {
		t.Fatalf("unexpected decoded media: seq=%d media=%q", seq, media)
	}
	if _, _, err := DecodeMediaPayload([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for short media payload")
	}

	var rw ReplayWindow
	if !rw.Accept(10) || !rw.Accept(12) || !rw.Accept(11) {
		t.Fatal("expected in-order and in-window out-of-order packets accepted")
	}
	if rw.Accept(12) || rw.Accept(11) {
		t.Fatal("expected duplicate packets rejected")
	}
	if !rw.Accept(100) {
		t.Fatal("expected window advance accepted")
	}
	if rw.Accept(36) {
		t.Fatal("expected packet older than 64 behind maxSeq rejected")
	}
}

func TestVerifySTUNMessageIntegrity(t *testing.T) {
	icePwd := "supersecreticepwd12345678"
	username := []byte("ufragA:ufragB")
	pad := (4 - len(username)%4) % 4
	userAttrLen := 4 + len(username) + pad
	miAttrLen := 4 + stunMessageIntegrityLen
	totalAttrLen := userAttrLen + miAttrLen

	pkt := make([]byte, stunMinHeaderSize+totalAttrLen)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalAttrLen))
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	binary.BigEndian.PutUint16(pkt[20:22], stunAttrUsername)
	binary.BigEndian.PutUint16(pkt[22:24], uint16(len(username)))
	copy(pkt[24:], username)

	miOff := stunMinHeaderSize + userAttrLen
	binary.BigEndian.PutUint16(pkt[miOff:miOff+2], stunAttrMessageIntegrity)
	binary.BigEndian.PutUint16(pkt[miOff+2:miOff+4], stunMessageIntegrityLen)

	mac := hmac.New(sha1.New, []byte(icePwd))
	mac.Write(pkt[:miOff])
	copy(pkt[miOff+4:miOff+4+stunMessageIntegrityLen], mac.Sum(nil))

	orig := append([]byte(nil), pkt...)
	if !VerifySTUNMessageIntegrity(pkt, icePwd) {
		t.Fatal("expected valid STUN MESSAGE-INTEGRITY to pass")
	}
	if !bytes.Equal(pkt, orig) {
		t.Fatal("VerifySTUNMessageIntegrity mutated input datagram")
	}
	if VerifySTUNMessageIntegrity(pkt, "wrong-password") {
		t.Fatal("expected wrong ICE password to fail")
	}
	tampered := append([]byte(nil), pkt...)
	tampered[25] ^= 0x01
	if VerifySTUNMessageIntegrity(tampered, icePwd) {
		t.Fatal("expected tampered STUN packet to fail")
	}
}
