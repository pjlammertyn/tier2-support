package protocol

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 5389 §15.4 mandates HMAC-SHA1 for STUN MESSAGE-INTEGRITY.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// T2SPMagic identifies Tier2 Support UDP 3478 multiplexed datagrams ("T2SP").
	T2SPMagic uint32 = 0x54325350
	// T2SPVersion is the current binary UDP frame protocol version.
	T2SPVersion byte = 0x01
	// T2SPHeaderSize is Magic(4) + Version(1) + Type(1) + SessionUUID(16) + HMAC-SHA256(32).
	T2SPHeaderSize = 54

	// FrameTypeRegister keeps the agent's outbound UDP pinhole open and binds its source addr.
	FrameTypeRegister byte = 0x01
	// FrameTypeMedia wraps DTLS-SRTP or STUN datagrams from Agent to Console.
	FrameTypeMedia byte = 0x02
	// FrameTypeMediaC2A wraps DTLS-SRTP or STUN datagrams from Console to Agent (prevents cross-direction reflection).
	FrameTypeMediaC2A byte = 0x03
	// MaxUDPMediaPayloadBytes caps inner DTLS/STUN media payloads forwarded over T2SP.
	MaxUDPMediaPayloadBytes = 65000

	stunMagicCookie          uint32 = 0x2112A442
	stunAttrUsername         uint16 = 0x0006
	stunAttrMessageIntegrity uint16 = 0x0008
	stunMinHeaderSize               = 20
	stunMessageIntegrityLen         = 20
)

var (
	// ErrInvalidUDPFrame indicates a malformed or non-T2SP UDP datagram.
	ErrInvalidUDPFrame = errors.New("invalid T2SP UDP frame")
	// ErrInvalidUDPHMAC indicates failed HMAC-SHA256 authentication on a T2SP UDP frame.
	ErrInvalidUDPHMAC = errors.New("invalid T2SP UDP HMAC")
)

// UDPFrame represents a parsed T2SP binary UDP 3478 datagram.
type UDPFrame struct {
	Version     byte
	Type        byte
	SessionUUID [16]byte
	HMAC        [32]byte
	Payload     []byte
	RawHeader   [22]byte
}

// IsT2SPFrame returns true if datagram begins with the 4-byte T2SP magic header.
func IsT2SPFrame(datagram []byte) bool {
	return len(datagram) >= T2SPHeaderSize && binary.BigEndian.Uint32(datagram[0:4]) == T2SPMagic
}

// EncodeUDPFrame serializes a signed T2SP frame using hmacKey over Header[0:22] || payload.
func EncodeUDPFrame(frameType byte, sessionUUID [16]byte, hmacKey, payload []byte) []byte {
	frame := make([]byte, T2SPHeaderSize+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], T2SPMagic)
	frame[4] = T2SPVersion
	frame[5] = frameType
	copy(frame[6:22], sessionUUID[:])
	copy(frame[T2SPHeaderSize:], payload)

	mac := hmac.New(sha256.New, hmacKey)
	mac.Write(frame[0:22])
	mac.Write(payload)
	copy(frame[22:54], mac.Sum(nil))
	return frame
}

// DecodeUDPFrame parses a T2SP datagram without verifying its HMAC (look up session key first).
func DecodeUDPFrame(datagram []byte) (UDPFrame, error) {
	var f UDPFrame
	if len(datagram) < T2SPHeaderSize {
		return f, fmt.Errorf("%w: length %d < %d", ErrInvalidUDPFrame, len(datagram), T2SPHeaderSize)
	}
	if binary.BigEndian.Uint32(datagram[0:4]) != T2SPMagic {
		return f, fmt.Errorf("%w: bad magic", ErrInvalidUDPFrame)
	}
	if datagram[4] != T2SPVersion {
		return f, fmt.Errorf("%w: unsupported version %d", ErrInvalidUDPFrame, datagram[4])
	}
	if datagram[5] != FrameTypeRegister && datagram[5] != FrameTypeMedia && datagram[5] != FrameTypeMediaC2A {
		return f, fmt.Errorf("%w: unknown type %d", ErrInvalidUDPFrame, datagram[5])
	}
	f.Version = datagram[4]
	f.Type = datagram[5]
	copy(f.SessionUUID[:], datagram[6:22])
	copy(f.HMAC[:], datagram[22:54])
	copy(f.RawHeader[:], datagram[0:22])
	f.Payload = datagram[T2SPHeaderSize:]
	return f, nil
}

// VerifyHMAC validates the frame's HMAC-SHA256 in constant time.
func (f UDPFrame) VerifyHMAC(hmacKey []byte) error {
	if len(hmacKey) == 0 {
		return ErrInvalidUDPHMAC
	}
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write(f.RawHeader[:])
	mac.Write(f.Payload)
	expected := mac.Sum(nil)
	if subtle.ConstantTimeCompare(f.HMAC[:], expected) != 1 {
		return ErrInvalidUDPHMAC
	}
	return nil
}

// EncodeRegisterPayload encodes an 8-byte UTC UnixNano timestamp for replay-protected registration.
func EncodeRegisterPayload(now time.Time) []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(now.UTC().UnixNano()))
	return buf
}

// DecodeRegisterTimestamp decodes and validates the timestamp in a FrameTypeRegister payload.
func DecodeRegisterTimestamp(payload []byte) (time.Time, error) {
	if len(payload) < 8 {
		return time.Time{}, fmt.Errorf("%w: register payload too short", ErrInvalidUDPFrame)
	}
	ns := int64(binary.BigEndian.Uint64(payload[:8]))
	return time.Unix(0, ns).UTC(), nil
}

// EncodeMediaPayload prepends an 8-byte monotonic sequence number to a FrameTypeMedia payload.
func EncodeMediaPayload(seq uint64, media []byte) []byte {
	buf := make([]byte, 8+len(media))
	binary.BigEndian.PutUint64(buf[:8], seq)
	copy(buf[8:], media)
	return buf
}

// DecodeMediaPayload extracts the 8-byte sequence number and inner media bytes from a FrameTypeMedia payload.
func DecodeMediaPayload(payload []byte) (uint64, []byte, error) {
	if len(payload) < 8 {
		return 0, nil, fmt.Errorf("%w: media payload too short", ErrInvalidUDPFrame)
	}
	return binary.BigEndian.Uint64(payload[:8]), payload[8:], nil
}

// ReplayWindow implements a 64-packet sliding replay-protection window.
type ReplayWindow struct {
	mu          sync.Mutex
	initialized bool
	maxSeq      uint64
	bitmap      uint64
}

// Accept reports whether seq has not been seen yet and lies within the 64-packet replay window.
func (w *ReplayWindow) Accept(seq uint64) bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.initialized {
		w.initialized = true
		w.maxSeq = seq
		w.bitmap = 1
		return true
	}
	if seq > w.maxSeq {
		diff := seq - w.maxSeq
		if diff >= 64 {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << diff) | 1
		}
		w.maxSeq = seq
		return true
	}
	diff := w.maxSeq - seq
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if w.bitmap&mask != 0 {
		return false
	}
	w.bitmap |= mask
	return true
}

// VerifySTUNMessageIntegrity validates an RFC 5389 §15.4 HMAC-SHA1 MESSAGE-INTEGRITY attribute
// against the ICE password in constant time without mutating datagram.
func VerifySTUNMessageIntegrity(datagram []byte, icePwd string) bool {
	if icePwd == "" || len(datagram) < stunMinHeaderSize {
		return false
	}
	if datagram[0]&0xC0 != 0 {
		return false
	}
	if binary.BigEndian.Uint32(datagram[4:8]) != stunMagicCookie {
		return false
	}
	msgLen := int(binary.BigEndian.Uint16(datagram[2:4]))
	if stunMinHeaderSize+msgLen > len(datagram) {
		return false
	}
	end := stunMinHeaderSize + msgLen
	offset := stunMinHeaderSize
	for offset+4 <= end {
		attrType := binary.BigEndian.Uint16(datagram[offset : offset+2])
		attrLen := int(binary.BigEndian.Uint16(datagram[offset+2 : offset+4]))
		valStart := offset + 4
		if valStart+attrLen > end {
			return false
		}
		if attrType == stunAttrMessageIntegrity {
			if attrLen != stunMessageIntegrityLen {
				return false
			}
			// Per RFC 5389 §15.4, the STUN length field covers up to and including MESSAGE-INTEGRITY (24 bytes).
			var hdr [stunMinHeaderSize]byte
			copy(hdr[:], datagram[:stunMinHeaderSize])
			adjustedLen := (offset - stunMinHeaderSize) + 4 + stunMessageIntegrityLen
			binary.BigEndian.PutUint16(hdr[2:4], uint16(adjustedLen))

			mac := hmac.New(sha1.New, []byte(icePwd)) //nolint:gosec // RFC 5389 §15.4 requires HMAC-SHA1.
			mac.Write(hdr[:])
			mac.Write(datagram[stunMinHeaderSize:offset])
			expected := mac.Sum(nil)
			return subtle.ConstantTimeCompare(datagram[valStart:valStart+attrLen], expected) == 1
		}
		padded := (attrLen + 3) &^ 3
		if valStart+padded > end {
			return false
		}
		offset = valStart + padded
	}
	return false
}

// ExtractSTUNUsername parses an RFC 5389 STUN packet and extracts the USERNAME attribute split on ':'.
// Browser ICE requests send USERNAME="<tailrtc_ufrag>:<browser_ufrag>".
func ExtractSTUNUsername(datagram []byte) (localUfrag, remoteUfrag string, ok bool) {
	if len(datagram) < stunMinHeaderSize {
		return "", "", false
	}
	// RFC 5389: top two bits of STUN message type must be 00, magic cookie is 0x2112A442.
	if datagram[0]&0xC0 != 0 {
		return "", "", false
	}
	if binary.BigEndian.Uint32(datagram[4:8]) != stunMagicCookie {
		return "", "", false
	}
	msgLen := int(binary.BigEndian.Uint16(datagram[2:4]))
	if stunMinHeaderSize+msgLen > len(datagram) {
		return "", "", false
	}

	attrs := datagram[stunMinHeaderSize : stunMinHeaderSize+msgLen]
	for len(attrs) >= 4 {
		attrType := binary.BigEndian.Uint16(attrs[0:2])
		attrLen := int(binary.BigEndian.Uint16(attrs[2:4]))
		attrs = attrs[4:]
		if attrLen > len(attrs) {
			return "", "", false
		}
		if attrType == stunAttrUsername {
			val := string(attrs[:attrLen])
			parts := strings.SplitN(val, ":", 2)
			if len(parts) == 2 {
				return parts[0], parts[1], true
			}
			return val, "", true
		}
		// STUN attributes are padded to 4-byte boundaries.
		padded := (attrLen + 3) &^ 3
		if padded > len(attrs) {
			return "", "", false
		}
		attrs = attrs[padded:]
	}
	return "", "", false
}
