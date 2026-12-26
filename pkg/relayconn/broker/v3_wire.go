package broker

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
)

// RFC011 §6. A socket reader must test the length of the complete
// datagram. Reading into a buffer of v3MaxPacket bytes could truncate
// oversized packets into otherwise valid inputs.
const (
	v3Probe byte = iota + 1
	v3Cookie
	v3Client
	v3Server
	v3Confirm
	v3Ready
	v3Record
)

const (
	v3Version      = 3
	v3Role         = 2
	v3MaxPacket    = 1232
	v3Header       = 22
	v3ProbeLen     = 87
	v3CookieLen    = 60
	v3ConfirmLen   = 86
	v3ReadyLen     = 86
	v3RecordHeader = 30
	v3RecordCost   = 46

	v3Split      = 1024
	v3COffset    = 128
	v3SOffset    = 26
	v3CLen       = 1265
	v3SLen       = 6592
	v3KeyAt      = 49
	v3IdentityAt = 1169
	v3ProofAt    = 3155
	v3FinishedAt = 6528
)

var (
	errV3Wire       = errors.New("invalid broker packet")
	errV3Version    = errors.New("unsupported broker version")
	errV3Key        = errors.New("broker key generation failed")
	errV3Source     = errors.New("invalid broker source")
	errV3Flight     = errors.New("unexpected broker flight")
	errV3Conflict   = errors.New("conflicting broker fragments")
	errV3Commitment = errors.New("broker hello commitment mismatch")
	errV3Cookie     = errors.New("invalid broker cookie")
	errV3Clock      = errors.New("invalid broker clock")
	errV3Expired    = errors.New("broker setup expired")
	errV3Closed     = errors.New("broker setup closed")
)

type v3Redacted struct{}

func (v3Redacted) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted]"))
}

func (v3Redacted) MarshalText() ([]byte, error) {
	return []byte("[redacted]"), nil
}

func (v3Redacted) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

type v3ID [16]byte

func randomIDV3() (v3ID, error) {
	var id v3ID
	if _, err := rand.Read(id[:]); err != nil || id == (v3ID{}) {
		return v3ID{}, errV3Key
	}
	return id, nil
}

func putHeaderV3(raw []byte, kind byte, id v3ID) {
	copy(raw, "KBRK")
	raw[4], raw[5] = v3Version, kind
	copy(raw[6:v3Header], id[:])
}

func addressV3(a netip.AddrPort) ([6]byte, error) {
	if !a.Addr().Is4() || a.Port() == 0 {
		return [6]byte{}, errV3Source
	}
	ip := a.Addr().As4()
	var raw [6]byte
	copy(raw[:4], ip[:])
	binary.BigEndian.PutUint16(raw[4:], a.Port())
	return raw, nil
}

func readAddressV3(raw []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw)),
		binary.BigEndian.Uint16(raw[4:6]))
}

// raw is borrowed only for the duration of dispatch.
type v3Packet struct {
	v3Redacted
	raw  []byte
	id   v3ID
	kind byte
}

func parseV3(raw []byte) (v3Packet, error) {
	if len(raw) < v3Header || len(raw) > v3MaxPacket ||
		string(raw[:4]) != "KBRK" {
		return v3Packet{}, errV3Wire
	}
	if raw[4] != v3Version {
		return v3Packet{}, errV3Version
	}
	p := v3Packet{raw: raw, id: v3ID(raw[6:v3Header]), kind: raw[5]}
	if p.id == (v3ID{}) {
		return v3Packet{}, errV3Wire
	}
	var valid bool
	switch p.kind {
	case v3Probe:
		valid = len(raw) == v3ProbeLen && raw[v3Header] == v3Role
	case v3Cookie:
		valid = len(raw) == v3CookieLen &&
			readAddressV3(raw[v3Header:]).Port() != 0
	case v3Client:
		valid = validPieceV3(raw, v3COffset, v3CLen) &&
			readAddressV3(raw[v3Header:]).Port() != 0
	case v3Server:
		valid = validPieceV3(raw, v3SOffset, v3SLen)
	case v3Confirm:
		valid = len(raw) == v3ConfirmLen
	case v3Ready:
		valid = len(raw) == v3ReadyLen && v3ID(raw[v3Header:]) != (v3ID{})
	case v3Record:
		valid = len(raw) > v3RecordCost &&
			binary.BigEndian.Uint64(raw[v3Header:]) != 0
	}
	if !valid {
		return v3Packet{}, errV3Wire
	}
	return p, nil
}

func validPieceV3(raw []byte, offset, total int) bool {
	if len(raw) < offset {
		return false
	}
	h := raw[offset-4 : offset]
	n := (total + v3Split - 1) / v3Split
	i := int(h[0])
	return i < n && int(h[1]) == n &&
		int(binary.BigEndian.Uint16(h[2:])) == total &&
		len(raw) == offset+min(v3Split, total-i*v3Split)
}

// Exactly one Probe and challenge bind every fragment and checkpoint.
type v3Challenge struct {
	v3Redacted
	p [v3ProbeLen]byte
	b [v3CookieLen]byte
}

func (c *v3Challenge) id() v3ID {
	return v3ID(c.p[6:v3Header])
}

func (c *v3Challenge) fragments(kind byte, hello []byte) ([][]byte, error) {
	offset, total := v3SOffset, v3SLen
	switch kind {
	case v3Client:
		offset, total = v3COffset, v3CLen
	case v3Server:
	default:
		return nil, errV3Flight
	}
	id := c.id()
	if len(hello) != total || hello[0] != v3Role ||
		v3ID(hello[1:17]) != id || id == (v3ID{}) ||
		v3ID(c.b[6:v3Header]) != id {
		return nil, errV3Wire
	}
	out := make([][]byte, (total+v3Split-1)/v3Split)
	for i := range out {
		body := hello[i*v3Split : min((i+1)*v3Split, total)]
		raw := make([]byte, offset+len(body))
		putHeaderV3(raw, kind, id)
		if kind == v3Client {
			copy(raw[v3Header:v3CookieLen], c.b[v3Header:])
			copy(raw[v3CookieLen:offset-4], c.p[v3Header+1:])
		}
		raw[offset-4], raw[offset-3] = byte(i), byte(len(out))
		binary.BigEndian.PutUint16(raw[offset-2:], uint16(total))
		copy(raw[offset:], body)
		out[i] = raw
	}
	return out, nil
}
