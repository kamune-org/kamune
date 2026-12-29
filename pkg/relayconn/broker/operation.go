package broker

import (
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
)

// RFC011 §8. These are plaintext kinds inside protected records,
// independent of setup types and RFC010 service and role assignments.
const (
	opRegister byte = iota + 1
	opRegistered
	opRefresh
	opWithdraw
	opMatched
	opAck
	opRefused
	opWithdrawn
)

const (
	roleListen      = 1
	roleDial        = 2
	useOnce         = 1
	useReusable     = 2
	c2S             = 1
	s2C             = 2
	unknown         = 8
	operationPrefix = 25
)

var (
	errOperation   = errors.New("invalid broker operation")
	errAssociation = errors.New("unrelated broker operation")
)

// A reference authorizes no operation without the original channel.
// The public invitation instance can never substitute for the reference.
type registrationRef struct {
	redacted
	value [16]byte
}

type instanceID struct {
	redacted
	value [16]byte
}

type matchID struct {
	redacted
	value [16]byte
}

type routingID struct {
	redacted
	value [32]byte
}

type opTuple struct {
	create, number, operation uint64
}

type operation struct {
	redacted
	self, peer netip.AddrPort
	opTuple
	created, expiry         uint64
	lease                   uint32
	rid                     routingID
	ref                     registrationRef
	match                   matchID
	instance                instanceID
	kind, role, use, reason byte
}

func (o operation) validTuple(dir byte) bool {
	if o.create == 0 || o.number == 0 || o.operation == 0 {
		return false
	}
	switch o.kind {
	case opRegister, opAck:
		return dir == c2S && o.number == 1
	case opRefresh, opWithdraw:
		return dir == c2S && o.number > 1
	case opMatched:
		return dir == s2C && o.number == 1
	case opRegistered, opRefused:
		return dir == s2C
	case opWithdrawn:
		return dir == s2C && o.number > 1
	}
	return false
}

func parseRegistration(o *operation, b []byte) bool {
	if len(b) < 34 {
		return false
	}
	o.rid, o.role, o.use = routingID{value: [32]byte(b)}, b[32], b[33]
	if o.rid == (routingID{}) || o.role != roleListen && o.role != roleDial {
		return false
	}
	if o.use == useReusable {
		return len(b) == 34
	}
	if o.use != useOnce || len(b) != 50 && len(b) != 66 {
		return false
	}
	o.created = binary.BigEndian.Uint64(b[34:42])
	o.expiry = binary.BigEndian.Uint64(b[42:50])
	if o.created == 0 || o.expiry <= o.created || o.expiry > math.MaxInt64 ||
		o.expiry-o.created > 86400 {
		return false
	}
	if o.role == roleListen {
		return len(b) == 50
	}
	if len(b) != 66 {
		return false
	}
	o.instance = instanceID{value: [16]byte(b[50:])}
	return o.instance != (instanceID{})
}

// Decode the suffix from the original registration use. The length
// alone can never select a registration class.
func parseResult(o *operation, b []byte, use byte) bool {
	n := 26
	if o.kind == opMatched {
		n = 45
	}
	switch use {
	case useOnce:
		if len(b) != n+24 {
			return false
		}
		o.instance = instanceID{value: [16]byte(b[n:])}
		o.expiry = binary.BigEndian.Uint64(b[n+16:])
		if o.instance == (instanceID{}) || o.expiry == 0 || o.expiry > math.MaxInt64 {
			return false
		}
	case useReusable:
		if len(b) != n {
			return false
		}
	default:
		return false
	}
	o.ref = registrationRef{value: [16]byte(b)}
	if o.ref == (registrationRef{}) {
		return false
	}
	if o.kind == opRegistered {
		o.self = readAddress(b[16:22])
		o.lease = binary.BigEndian.Uint32(b[22:26])
		return o.self.Port() != 0 && o.lease != 0
	}
	o.match, o.role = matchID{value: [16]byte(b[16:32])}, b[32]
	o.self, o.peer = readAddress(b[33:39]), readAddress(b[39:45])
	return o.match != (matchID{}) &&
		(o.role == roleListen || o.role == roleDial) &&
		o.self.Port() != 0 && o.peer.Port() != 0 && o.self != o.peer
}

// Call only after checking the entire common prefix is present.
func parseTuple(raw []byte) opTuple {
	return opTuple{
		create:    binary.BigEndian.Uint64(raw[1:9]),
		number:    binary.BigEndian.Uint64(raw[9:17]),
		operation: binary.BigEndian.Uint64(raw[17:25]),
	}
}

func decodeOperation(raw []byte, dir, use byte) (operation, error) {
	if len(raw) < operationPrefix {
		return operation{}, errOperation
	}
	o := operation{kind: raw[0], opTuple: parseTuple(raw)}
	if !o.validTuple(dir) {
		return operation{}, errOperation
	}
	b := raw[operationPrefix:]
	var valid bool
	switch o.kind {
	case opRegister:
		valid = parseRegistration(&o, b) && (use == 0 || o.use == use)
	case opRegistered, opMatched:
		valid = parseResult(&o, b, use)
	case opRefresh, opWithdraw, opWithdrawn:
		if len(b) == 16 {
			o.ref = registrationRef{value: [16]byte(b)}
			valid = o.ref != (registrationRef{})
		}
	case opAck:
		if len(b) == 32 {
			o.ref = registrationRef{value: [16]byte(b[:16])}
			o.match = matchID{value: [16]byte(b[16:])}
			valid = o.ref != (registrationRef{}) && o.match != (matchID{})
		}
	case opRefused:
		if len(b) == 1 {
			o.reason = b[0]
			valid = o.reason >= 1 && o.reason <= unknown
		}
	}
	if !valid {
		return operation{}, errOperation
	}
	return o, nil
}

func (o operation) encode(dir, use byte) ([]byte, error) {
	if !o.validTuple(dir) {
		return nil, errOperation
	}
	b := make([]byte, 1, 94)
	b[0] = o.kind
	for _, n := range [...]uint64{o.create, o.number, o.operation} {
		b = binary.BigEndian.AppendUint64(b, n)
	}
	switch o.kind {
	case opRegister:
		b = append(b, o.rid.value[:]...)
		b = append(b, o.role, o.use)
		if o.use == useOnce {
			b = binary.BigEndian.AppendUint64(b, o.created)
			b = binary.BigEndian.AppendUint64(b, o.expiry)
			if o.role == roleDial {
				b = append(b, o.instance.value[:]...)
			}
		}
	case opRegistered, opMatched:
		self, err := address(o.self)
		if err != nil {
			return nil, errOperation
		}
		b = append(b, o.ref.value[:]...)
		if o.kind == opRegistered {
			b = append(b, self[:]...)
			b = binary.BigEndian.AppendUint32(b, o.lease)
		} else {
			peer, err := address(o.peer)
			if err != nil {
				return nil, errOperation
			}
			b = append(b, o.match.value[:]...)
			b = append(b, o.role)
			b = append(b, self[:]...)
			b = append(b, peer[:]...)
		}
		if use == useOnce {
			b = append(b, o.instance.value[:]...)
			b = binary.BigEndian.AppendUint64(b, o.expiry)
		}
	case opRefresh, opWithdraw, opWithdrawn:
		b = append(b, o.ref.value[:]...)
	case opAck:
		b = append(b, o.ref.value[:]...)
		b = append(b, o.match.value[:]...)
	case opRefused:
		b = append(b, o.reason)
	}
	// Check the same wire constraints in both directions and reject
	// unused fields instead of silently dropping them.
	if got, err := decodeOperation(b, dir, use); err != nil || got != o {
		clear(b)
		return nil, errOperation
	}
	return b, nil
}
