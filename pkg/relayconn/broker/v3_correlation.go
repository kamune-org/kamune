package broker

import "net/netip"

// Private projection of one owner's validated state, selected on the
// authenticated channel. This check cannot create a lease or move a
// clock. Installation, eligibility and terminal state are separate.
type v3Association struct {
	v3Redacted
	self, peer netip.AddrPort
	register   v3Operation
	current    v3Operation
	expiry     uint64
	channel    v3ID
	ref        v3Ref
	instance   v3Instance
	match      v3Match
}

func (a *v3Association) invitation(o v3Operation) bool {
	r := &a.register
	if r.use == v3Reuse {
		return a.instance == (v3Instance{}) && a.expiry == 0
	}
	if r.use != v3Once || o.expiry <= r.created || o.expiry > r.expiry {
		return false
	}
	if r.role == v3Dial && (o.expiry != r.expiry || o.instance != r.instance) {
		return false
	}
	if a.instance == (v3Instance{}) {
		// First creation reply, including Matched arriving first.
		return a.expiry == 0 && a.ref == (v3Ref{})
	}
	return o.expiry == a.expiry && o.instance == a.instance
}

// Matched and its acknowledgment always refer to the original creation.
// Other replies belong to the current mutation. Even a known tuple
// cannot move to another channel or registration.
func (a *v3Association) accepts(channel v3ID, o v3Operation) bool {
	r := &a.register
	if channel == (v3ID{}) || channel != a.channel || r.kind != v3Register ||
		o.create != r.create {
		return false
	}
	if o.kind == v3Ack {
		return o.v3Tuple == r.v3Tuple && o.ref == a.ref && o.match == a.match
	}
	if o.kind == v3Matched {
		return o.v3Tuple == r.v3Tuple && o.role == r.role && o.self == a.self &&
			(a.ref == (v3Ref{}) || o.ref == a.ref) &&
			(a.match == (v3Match{}) || o.match == a.match && o.peer == a.peer) &&
			a.invitation(o)
	}
	if a.match != (v3Match{}) {
		return false
	}
	m := &a.current
	if o.v3Tuple != m.v3Tuple {
		return false
	}
	switch m.kind {
	case v3Register:
		if *m != *r {
			return false
		}
	case v3Withdraw, v3Refresh:
		if a.ref == (v3Ref{}) || m.ref != a.ref {
			return false
		}
	default:
		return false
	}
	switch o.kind {
	case v3Refused:
		return true
	case v3Withdrawn:
		return m.kind == v3Withdraw && o.ref == a.ref
	case v3Registered:
		return m.kind != v3Withdraw && o.self == a.self &&
			(a.ref == (v3Ref{}) || o.ref == a.ref) && a.invitation(o)
	}
	return false
}

func (a *v3Association) check(
	channel v3ID, raw []byte, dir byte,
) (v3Operation, error) {
	o, err := decodeOperationV3(raw, dir, a.register.use)
	if err != nil {
		return v3Operation{}, err
	}
	if !a.accepts(channel, o) {
		return v3Operation{}, errV3Association
	}
	return o, nil
}
