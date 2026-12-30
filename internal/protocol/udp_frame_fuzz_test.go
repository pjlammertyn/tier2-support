package protocol

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"testing"
	"time"
)

func FuzzDecodeUDPFrame(f *testing.F) {
	var id [16]byte
	id[0] = 0x01
	key := []byte("0123456789abcdef0123456789abcdef")
	f.Add(EncodeUDPFrame(FrameTypeRegister, id, key, EncodeRegisterPayload(time.Unix(1700000000, 0).UTC())))
	f.Add(EncodeUDPFrame(FrameTypeMedia, id, key, EncodeMediaPayload(1, []byte("rtp"))))
	f.Add(EncodeUDPFrame(FrameTypeMediaC2A, id, key, EncodeMediaPayload(1, []byte("rtp"))))
	f.Add([]byte{})
	f.Add([]byte("T2SP"))
	f.Add(make([]byte, T2SPHeaderSize))

	f.Fuzz(func(_ *testing.T, data []byte) {
		frame, err := DecodeUDPFrame(data)
		if err != nil {
			return
		}
		_ = frame.VerifyHMAC(key)
		switch frame.Type {
		case FrameTypeRegister:
			_, _ = DecodeRegisterTimestamp(frame.Payload)
		case FrameTypeMedia, FrameTypeMediaC2A:
			_, _, _ = DecodeMediaPayload(frame.Payload)
		}
	})
}

func FuzzSTUNParsers(f *testing.F) {
	icePwd := "supersecreticepwd12345678"
	username := []byte("ufragA:ufragB")
	pad := (4 - len(username)%4) % 4
	userAttrLen := 4 + len(username) + pad
	totalAttrLen := userAttrLen + 4 + stunMessageIntegrityLen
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

	f.Add(pkt)
	f.Add([]byte{})
	f.Add(make([]byte, stunMinHeaderSize))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _, _ = ExtractSTUNUsername(data)
		_ = VerifySTUNMessageIntegrity(data, icePwd)
	})
}
