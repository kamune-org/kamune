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
	v3Register byte = iota + 1
	v3Registered
	v3Refresh
	v3Withdraw
	v3Matched
	v3Ack
	v3Refused
	v3Withdrawn
)

const (
	v3Listen  = 1
	v3Dial    = 2
	v3Once    = 1
	v3Reuse   = 2
	v3C2S     = 1
	v3S2C     = 2
	v3Unknown = 8
	v3Prefix  = 25
)

var (
	errV3Operation   = errors.New("invalid broker operation")
	errV3Association = errors.New("unrelated broker operation")
)

// A reference authorizes no operation without the original channel.
// The public invitation instance can never substitute for the reference.
type v3Ref struct {
	v3Redacted
	value [16]byte
}

type v3Instance struct {
	v3Redacted
	value [16]byte
}

type v3Match struct {
	v3Redacted
	value [16]byte
}

type v3RID struct {
	v3Redacted
	value [32]byte
}

type v3Tuple struct {
	create, number, operation uint64
}

type v3Operation struct {
	v3Redacted
	self, peer netip.AddrPort
	v3Tuple
	created, expiry         uint64
	lease                   uint32
	rid                     v3RID
	ref                     v3Ref
	match                   v3Match
	instance                v3Instance
	kind, role, use, reason byte
}

func (o v3Operation) validTuple(dir byte) bool {
	if o.create == 0 || o.number == 0 || o.operation == 0 {
		return false
	}
	switch o.kind {
	case v3Register, v3Ack:
		return dir == v3C2S && o.number == 1
	case v3Refresh, v3Withdraw:
		return dir == v3C2S && o.number > 1
	case v3Matched:
		return dir == v3S2C && o.number == 1
	case v3Registered, v3Refused:
		return dir == v3S2C
	case v3Withdrawn:
		return dir == v3S2C && o.number > 1
	}
	return false
}

func registrationV3(o *v3Operation, b []byte) bool {
	if len(b) < 34 {
		return false
	}
	o.rid, o.role, o.use = v3RID{value: [32]byte(b)}, b[32], b[33]
	if o.rid == (v3RID{}) || o.role != v3Listen && o.role != v3Dial {
		return false
	}
	if o.use == v3Reuse {
		return len(b) == 34
	}
	if o.use != v3Once || len(b) != 50 && len(b) != 66 {
		return false
	}
	o.created = binary.BigEndian.Uint64(b[34:42])
	o.expiry = binary.BigEndian.Uint64(b[42:50])
	if o.created == 0 || o.expiry <= o.created || o.expiry > math.MaxInt64 ||
		o.expiry-o.created > 86400 {
		return false
	}
	if o.role == v3Listen {
		return len(b) == 50
	}
	if len(b) != 66 {
		return false
	}
	o.instance = v3Instance{value: [16]byte(b[50:])}
	return o.instance != (v3Instance{})
}

// Decode the suffix from the original registration use. The length
// alone can never select a registration class.
func resultV3(o *v3Operation, b []byte, use byte) bool {
	n := 26
	if o.kind == v3Matched {
		n = 45
	}
	switch use {
	case v3Once:
		if len(b) != n+24 {
			return false
		}
		o.instance = v3Instance{value: [16]byte(b[n:])}
		o.expiry = binary.BigEndian.Uint64(b[n+16:])
		if o.instance == (v3Instance{}) || o.expiry == 0 || o.expiry > math.MaxInt64 {
			return false
		}
	case v3Reuse:
		if len(b) != n {
			return false
		}
	default:
		return false
	}
	o.ref = v3Ref{value: [16]byte(b)}
	if o.ref == (v3Ref{}) {
		return false
	}
	if o.kind == v3Registered {
		o.self = readAddressV3(b[16:22])
		o.lease = binary.BigEndian.Uint32(b[22:26])
		return o.self.Port() != 0 && o.lease != 0
	}
	o.match, o.role = v3Match{value: [16]byte(b[16:32])}, b[32]
	o.self, o.peer = readAddressV3(b[33:39]), readAddressV3(b[39:45])
	return o.match != (v3Match{}) && (o.role == v3Listen || o.role == v3Dial) &&
		o.self.Port() != 0 && o.peer.Port() != 0 && o.self != o.peer
}

// Call only after checking the entire common prefix is present.
func tupleV3(raw []byte) v3Tuple {
	return v3Tuple{
		create:    binary.BigEndian.Uint64(raw[1:9]),
		number:    binary.BigEndian.Uint64(raw[9:17]),
		operation: binary.BigEndian.Uint64(raw[17:25]),
	}
}

func decodeOperationV3(raw []byte, dir, use byte) (v3Operation, error) {
	if len(raw) < v3Prefix {
		return v3Operation{}, errV3Operation
	}
	o := v3Operation{kind: raw[0], v3Tuple: tupleV3(raw)}
	if !o.validTuple(dir) {
		return v3Operation{}, errV3Operation
	}
	b := raw[v3Prefix:]
	var valid bool
	switch o.kind {
	case v3Register:
		valid = registrationV3(&o, b) && (use == 0 || o.use == use)
	case v3Registered, v3Matched:
		valid = resultV3(&o, b, use)
	case v3Refresh, v3Withdraw, v3Withdrawn:
		if len(b) == 16 {
			o.ref = v3Ref{value: [16]byte(b)}
			valid = o.ref != (v3Ref{})
		}
	case v3Ack:
		if len(b) == 32 {
			o.ref = v3Ref{value: [16]byte(b[:16])}
			o.match = v3Match{value: [16]byte(b[16:])}
			valid = o.ref != (v3Ref{}) && o.match != (v3Match{})
		}
	case v3Refused:
		if len(b) == 1 {
			o.reason = b[0]
			valid = o.reason >= 1 && o.reason <= v3Unknown
		}
	}
	if !valid {
		return v3Operation{}, errV3Operation
	}
	return o, nil
}

func (o v3Operation) encode(dir, use byte) ([]byte, error) {
	if !o.validTuple(dir) {
		return nil, errV3Operation
	}
	b := make([]byte, 1, 94)
	b[0] = o.kind
	for _, n := range [...]uint64{o.create, o.number, o.operation} {
		b = binary.BigEndian.AppendUint64(b, n)
	}
	switch o.kind {
	case v3Register:
		b = append(b, o.rid.value[:]...)
		b = append(b, o.role, o.use)
		if o.use == v3Once {
			b = binary.BigEndian.AppendUint64(b, o.created)
			b = binary.BigEndian.AppendUint64(b, o.expiry)
			if o.role == v3Dial {
				b = append(b, o.instance.value[:]...)
			}
		}
	case v3Registered, v3Matched:
		self, err := addressV3(o.self)
		if err != nil {
			return nil, errV3Operation
		}
		b = append(b, o.ref.value[:]...)
		if o.kind == v3Registered {
			b = append(b, self[:]...)
			b = binary.BigEndian.AppendUint32(b, o.lease)
		} else {
			peer, err := addressV3(o.peer)
			if err != nil {
				return nil, errV3Operation
			}
			b = append(b, o.match.value[:]...)
			b = append(b, o.role)
			b = append(b, self[:]...)
			b = append(b, peer[:]...)
		}
		if use == v3Once {
			b = append(b, o.instance.value[:]...)
			b = binary.BigEndian.AppendUint64(b, o.expiry)
		}
	case v3Refresh, v3Withdraw, v3Withdrawn:
		b = append(b, o.ref.value[:]...)
	case v3Ack:
		b = append(b, o.ref.value[:]...)
		b = append(b, o.match.value[:]...)
	case v3Refused:
		b = append(b, o.reason)
	}
	// Check the same wire constraints in both directions and reject
	// unused fields instead of silently dropping them.
	if got, err := decodeOperationV3(b, dir, use); err != nil || got != o {
		clear(b)
		return nil, errV3Operation
	}
	return b, nil
}
