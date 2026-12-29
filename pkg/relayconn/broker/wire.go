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
// datagram. Reading into a buffer of maxPacket bytes could truncate
// oversized packets into otherwise valid inputs.
const (
	kindProbe byte = iota + 1
	kindCookie
	kindClient
	kindServer
	kindConfirm
	kindReady
	kindRecord
)

const (
	wireVersion    = 3
	brokerRole     = 2
	maxPacket      = 1232
	headerSize     = 22
	probeLen       = 87
	cookieLen      = 60
	confirmLen     = 86
	readyLen       = 86
	recordHeader   = 30
	recordOverhead = 46

	split        = 1024
	clientOffset = 128
	serverOffset = 26
	clientLen    = 1265
	serverLen    = 6592
	keyAt        = 49
	identityAt   = 1169
	proofAt      = 3155
	finishedAt   = 6528
)

var (
	errWire       = errors.New("invalid broker packet")
	errVersion    = errors.New("unsupported broker version")
	errKey        = errors.New("broker key generation failed")
	errSource     = errors.New("invalid broker source")
	errFlight     = errors.New("unexpected broker flight")
	errConflict   = errors.New("conflicting broker fragments")
	errCommitment = errors.New("broker hello commitment mismatch")
	errCookie     = errors.New("invalid broker cookie")
	errClock      = errors.New("invalid broker clock")
	errExpired    = errors.New("broker setup expired")
	errClosed     = errors.New("broker setup closed")
)

type redacted struct{}

func (redacted) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted]"))
}

func (redacted) MarshalText() ([]byte, error) {
	return []byte("[redacted]"), nil
}

func (redacted) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

type wireID [16]byte

func randomID() (wireID, error) {
	var id wireID
	if _, err := rand.Read(id[:]); err != nil || id == (wireID{}) {
		return wireID{}, errKey
	}
	return id, nil
}

func putHeader(raw []byte, kind byte, id wireID) {
	copy(raw, "KBRK")
	raw[4], raw[5] = wireVersion, kind
	copy(raw[6:headerSize], id[:])
}

func address(a netip.AddrPort) ([6]byte, error) {
	if !a.Addr().Is4() || a.Port() == 0 {
		return [6]byte{}, errSource
	}
	ip := a.Addr().As4()
	var raw [6]byte
	copy(raw[:4], ip[:])
	binary.BigEndian.PutUint16(raw[4:], a.Port())
	return raw, nil
}

func readAddress(raw []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw)),
		binary.BigEndian.Uint16(raw[4:6]))
}

// raw is borrowed only for the duration of dispatch.
type wirePacket struct {
	redacted
	raw  []byte
	id   wireID
	kind byte
}

func parse(raw []byte) (wirePacket, error) {
	if len(raw) < headerSize || len(raw) > maxPacket ||
		string(raw[:4]) != "KBRK" {
		return wirePacket{}, errWire
	}
	if raw[4] != wireVersion {
		return wirePacket{}, errVersion
	}
	p := wirePacket{raw: raw, id: wireID(raw[6:headerSize]), kind: raw[5]}
	if p.id == (wireID{}) {
		return wirePacket{}, errWire
	}
	var valid bool
	switch p.kind {
	case kindProbe:
		valid = len(raw) == probeLen && raw[headerSize] == brokerRole
	case kindCookie:
		valid = len(raw) == cookieLen &&
			readAddress(raw[headerSize:]).Port() != 0
	case kindClient:
		valid = validPiece(raw, clientOffset, clientLen) &&
			readAddress(raw[headerSize:]).Port() != 0
	case kindServer:
		valid = validPiece(raw, serverOffset, serverLen)
	case kindConfirm:
		valid = len(raw) == confirmLen
	case kindReady:
		valid = len(raw) == readyLen && wireID(raw[headerSize:]) != (wireID{})
	case kindRecord:
		valid = len(raw) > recordOverhead &&
			binary.BigEndian.Uint64(raw[headerSize:]) != 0
	}
	if !valid {
		return wirePacket{}, errWire
	}
	return p, nil
}

func validPiece(raw []byte, offset, total int) bool {
	if len(raw) < offset {
		return false
	}
	h := raw[offset-4 : offset]
	n := (total + split - 1) / split
	i := int(h[0])
	return i < n && int(h[1]) == n &&
		int(binary.BigEndian.Uint16(h[2:])) == total &&
		len(raw) == offset+min(split, total-i*split)
}

// Exactly one Probe and challenge bind every fragment and checkpoint.
type setupChallenge struct {
	redacted
	p [probeLen]byte
	b [cookieLen]byte
}

func (c *setupChallenge) id() wireID {
	return wireID(c.p[6:headerSize])
}

func (c *setupChallenge) fragments(kind byte, hello []byte) ([][]byte, error) {
	offset, total := serverOffset, serverLen
	switch kind {
	case kindClient:
		offset, total = clientOffset, clientLen
	case kindServer:
	default:
		return nil, errFlight
	}
	id := c.id()
	if len(hello) != total || hello[0] != brokerRole ||
		wireID(hello[1:17]) != id || id == (wireID{}) ||
		wireID(c.b[6:headerSize]) != id {
		return nil, errWire
	}
	out := make([][]byte, (total+split-1)/split)
	for i := range out {
		body := hello[i*split : min((i+1)*split, total)]
		raw := make([]byte, offset+len(body))
		putHeader(raw, kind, id)
		if kind == kindClient {
			copy(raw[headerSize:cookieLen], c.b[headerSize:])
			copy(raw[cookieLen:offset-4], c.p[headerSize+1:])
		}
		raw[offset-4], raw[offset-3] = byte(i), byte(len(out))
		binary.BigEndian.PutUint16(raw[offset-2:], uint16(total))
		copy(raw[offset:], body)
		out[i] = raw
	}
	return out, nil
}
