package broker

import "net/netip"

// Private projection of one owner's validated state, selected on the
// authenticated channel. This check cannot create a lease or move a
// clock. Installation, eligibility and terminal state are separate.
type association struct {
	redacted
	addresses  addressPolicy
	self, peer netip.AddrPort
	register   operation
	current    operation
	expiry     uint64
	channel    wireID
	ref        registrationRef
	instance   instanceID
	match      matchID
}

func (a *association) invitation(o operation) bool {
	r := &a.register
	if r.use == useReusable {
		return a.instance == (instanceID{}) && a.expiry == 0
	}
	if r.use != useOnce || o.expiry <= r.created || o.expiry > r.expiry {
		return false
	}
	if r.role == roleDial && (o.expiry != r.expiry || o.instance != r.instance) {
		return false
	}
	if a.instance == (instanceID{}) {
		// First creation reply, including Matched arriving first.
		return a.expiry == 0 && a.ref == (registrationRef{})
	}
	return o.expiry == a.expiry && o.instance == a.instance
}

// Matched and its acknowledgment always refer to the original creation.
// Other replies belong to the current mutation. Even a known tuple
// cannot move to another channel or registration.
func (a *association) accepts(channel wireID, o operation) bool {
	r := &a.register
	if channel == (wireID{}) || channel != a.channel || r.kind != opRegister ||
		o.create != r.create {
		return false
	}
	if o.kind == opAck {
		return o.opTuple == r.opTuple && o.ref == a.ref && o.match == a.match
	}
	if o.kind == opMatched {
		return o.opTuple == r.opTuple && o.role == r.role &&
			o.self == normalizeEndpoint(a.self) &&
			(a.ref == (registrationRef{}) || o.ref == a.ref) &&
			(a.match == (matchID{}) || o.match == a.match &&
				o.peer == normalizeEndpoint(a.peer)) &&
			a.invitation(o)
	}
	if a.match != (matchID{}) {
		return false
	}
	m := &a.current
	if o.opTuple != m.opTuple {
		return false
	}
	switch m.kind {
	case opRegister:
		if *m != *r {
			return false
		}
	case opWithdraw, opRefresh:
		if a.ref == (registrationRef{}) || m.ref != a.ref {
			return false
		}
	default:
		return false
	}
	switch o.kind {
	case opRefused:
		return true
	case opWithdrawn:
		return m.kind == opWithdraw && o.ref == a.ref
	case opRegistered:
		return m.kind != opWithdraw && o.self == normalizeEndpoint(a.self) &&
			(a.ref == (registrationRef{}) || o.ref == a.ref) && a.invitation(o)
	}
	return false
}

func (a *association) check(
	channel wireID, raw []byte, dir byte,
) (operation, error) {
	o, err := decodeOperation(raw, dir, a.register.use)
	if err != nil {
		return operation{}, err
	}
	if !a.accepts(channel, o) {
		return operation{}, errAssociation
	}
	if o.kind == opMatched && !a.addresses.permits(a.self, o.peer) {
		return operation{}, errDestination
	}
	return o, nil
}

// Open a client-side reply against the owner's current registration.
// Capture the authenticated mapping under the channel lock because
// the last valid record can retire the channel. The caller still owns
// eligibility, first delivery and the final check before dispatch.
func (r recordState) openReply(
	route wireRoute, raw []byte, a *association,
) (operation, error) {
	c := r.ch
	if c == nil || !c.client {
		return operation{}, errClosed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owned() {
		return operation{}, errClosed
	}
	observed := readAddress(c.observed[:])
	body, err := c.openLocked(route, raw)
	if err != nil {
		return operation{}, err
	}
	defer clear(body)
	if a == nil || observed != normalizeEndpoint(a.self) {
		return operation{}, errAssociation
	}
	o, err := a.check(c.id, body, s2C)
	if err != nil {
		return operation{}, err
	}
	if o.kind == opMatched && a.addresses.broker != c.route.remote {
		return operation{}, errDestination
	}
	return o, nil
}
