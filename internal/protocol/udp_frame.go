package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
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
	// FrameTypeMedia wraps DTLS-SRTP or STUN datagrams between Console and Agent.
	FrameTypeMedia byte = 0x02

	stunMagicCookie   uint32 = 0x2112A442
	stunAttrUsername  uint16 = 0x0006
	stunMinHeaderSize        = 20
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
	if datagram[5] != FrameTypeRegister && datagram[5] != FrameTypeMedia {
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
