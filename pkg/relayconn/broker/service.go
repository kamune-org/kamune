package broker

import (
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
)

// RFC011 §8. An unknown outcome (08) belongs to history lookup only.
const (
	v3Invalid byte = iota + 1
	v3Stale
	v3Busy
	v3Unavailable
	v3Expired
	v3Capacity
	v3Quota
)

// Immutable outcomes for the original recipient and, on a new match,
// the waiting party. The sender still has to check eligibility and seal
// each operation under the intended channel. A zero reply sends nothing.
type v3Reply struct {
	v3Redacted
	ticket  *v3Ticket
	channel *v3Channel
	result  v3Outcome
	class   v3OpClass
}

type v3Replies struct {
	v3Redacted
	sender, waiting v3Reply
}

// Process one protected datagram on an already admitted service
// channel. A decoded operation is never accepted from a raw caller.
func (r *v3Registry) receive(
	c *v3Channel, route v3Route, wire []byte,
) (v3Replies, error) {
	if c == nil {
		return v3Replies{}, errV3Closed
	}
	return r.ingest(c, route, wire)
}

// Select the account on this specific service and socket generation.
// Only authenticated record handling can expose an operation.
func (s *v3SetupService) record(
	route v3Route, wire []byte,
) (v3Replies, error) {
	if route.socket != s.socket || route.local != s.local {
		return v3Replies{}, errV3Source
	}
	return s.registry.ingest(nil, route, wire)
}

func (r *v3Registry) ingest(
	expected *v3Channel, route v3Route, wire []byte,
) (v3Replies, error) {
	receipt := r.clock.Now()
	p, err := parseV3(wire)
	if err != nil {
		return v3Replies{}, err
	}
	if p.kind != v3Record {
		return v3Replies{}, errV3Flight
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return v3Replies{}, errV3Closed
	}
	cost := v3Cost{v3CandidateWork: 1}
	err = r.spend(r.clock.Now(), route.remote.Addr(), cost)
	if err != nil {
		return v3Replies{}, err
	}
	a := r.byID[p.id]
	if a == nil || expected != nil && a.journal.channel != expected {
		return v3Replies{}, errV3Closed
	}
	c := a.journal.channel
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.route != route {
		return v3Replies{}, errV3Source
	}
	raw, err := c.openLocked(route, wire)
	defer clear(raw)
	if c.keys == nil {
		r.drop(a)
		if err == nil {
			err = errV3Closed
		}
	}
	if err != nil {
		return v3Replies{}, err
	}
	op, err := decodeOperationV3(raw, v3C2S, 0)
	if err != nil {
		return v3Replies{}, err
	}
	now := r.clock.Now()
	if now.Before(receipt) {
		r.history.failed = true
		return v3Replies{}, errV3Clock
	}
	if !r.current(a, now) {
		return v3Replies{}, errV3Closed
	}
	if err := r.admit(a, now, op); err != nil {
		return v3Replies{}, err
	}
	if err := r.history.sweep(now); err != nil {
		return v3Replies{}, err
	}
	s := a.slots[op.create]
	if s != nil && r.check(s, now) != nil {
		s = nil
	}
	var live *v3Serial
	if s != nil && s.notice != nil {
		if out, handled, err := s.terminal(op); handled {
			if err == nil && op.kind == v3Ack {
				r.stopDelivery(s)
			}
			out.sender.class = classV3(op)
			out.sender = r.enqueue(out.sender, now, false)
			return out, err
		}
	} else if s != nil {
		live = &s.serial
	}
	var result v3Outcome
	var other v3Reply
	if op.kind == v3Register {
		result, other, err = r.register(a, op, receipt, now, live)
	} else {
		result, err = a.journal.apply(now, op, live,
			func() (v3Operation, error) {
				return r.mutate(s, op, now)
			})
	}
	if err != nil {
		return v3Replies{}, err
	}
	primary := v3Reply{channel: c, result: result, class: classV3(op)}
	issued := r.history.last
	return v3Replies{
		sender:  r.enqueue(primary, issued, other.channel != nil),
		waiting: r.enqueue(other, issued, true),
	}, nil
}

// Match recovery takes priority over even a cached Registered.
// An ACK stops unsolicited resends for this recipient alone.
func (s *v3Slot) terminal(op v3Operation) (v3Replies, bool, error) {
	m := s.notice.result
	origin := s.serial.origin
	c := s.owner.journal.channel
	switch op.kind {
	case v3Ack:
		if op.v3Tuple != origin.v3Tuple || op.ref != m.body.ref ||
			op.match != m.body.match {
			return v3Replies{}, true, errV3Association
		}
		s.notice.acked = true
		return v3Replies{}, true, nil
	case v3Register:
		if op != origin {
			return v3Replies{}, true, errV3Conflict
		}
		return v3Replies{sender: v3Reply{channel: c, result: m}}, true, nil
	}
	// A fresh mutation on this exact retired reference can never
	// commit. Leave earlier, possibly committed operations to history.
	_, seen := s.owner.journal.ids[op.operation]
	if !seen && op.ref == s.serial.ref && op.number > s.serial.number {
		stale := v3Outcome{body: refusalV3(op.v3Tuple, v3Stale)}
		return v3Replies{sender: v3Reply{channel: c, result: stale}}, true, nil
	}
	return v3Replies{}, false, nil
}

func (s *v3Slot) registered(t v3Tuple) v3Operation {
	return v3Operation{
		kind: v3Registered, v3Tuple: t, ref: s.serial.ref,
		self: s.owner.addr, lease: s.grant.seconds,
		instance: s.grant.instance, expiry: s.grant.expiry,
	}
}

func (r *v3Registry) mutate(
	s *v3Slot, op v3Operation, now time.Time,
) (v3Operation, error) {
	if op.kind == v3Withdraw {
		r.remove(s)
		return v3Operation{
			kind: v3Withdrawn, v3Tuple: op.v3Tuple, ref: op.ref,
		}, nil
	}
	grant, err := s.lease.grant(now)
	if errors.Is(err, errV3Lease) {
		return refusalV3(op.v3Tuple, v3Expired), nil
	}
	if err != nil {
		return v3Operation{}, err
	}
	s.grant = grant
	return s.registered(op.v3Tuple), nil
}

// Validate the target and projected charges. Both channels are locked
// when there is a waiting peer. A failed check never evicts a live slot.
func (r *v3Registry) target(
	a *v3Account, op v3Operation, now time.Time,
) (*v3Slot, byte, error) {
	peer := r.waiting[op.rid]
	if peer != nil && !r.current(peer.owner, now) {
		peer = nil
	}
	if peer != nil {
		if err := r.check(peer, now); err != nil {
			if errors.Is(err, invitation.ErrExpired) &&
				op.use == v3Once && op.role == v3Dial &&
				op.instance == peer.grant.instance {
				return nil, v3Expired, nil
			}
			if !errors.Is(err, errV3Expired) &&
				!errors.Is(err, invitation.ErrExpired) {
				return nil, 0, err
			}
			peer = nil
		}
	}
	if peer == nil {
		if op.use == v3Once && op.role == v3Dial {
			return nil, v3Unavailable, nil
		}
	} else {
		existing := peer.serial.origin
		switch {
		case existing.use != op.use:
			return nil, v3Invalid, nil
		case existing.role == op.role:
			return nil, v3Busy, nil
		case peer.owner.addr == a.addr:
			return nil, v3Invalid, nil
		}
		if op.use == v3Once {
			err := peer.lease.offer.CheckDial(now, op.created, op.expiry,
				op.instance.value)
			switch {
			case err == nil:
			case errors.Is(err, invitation.ErrUnavailable):
				return nil, v3Unavailable, nil
			case errors.Is(err, invitation.ErrAcceptance):
				return nil, v3Invalid, nil
			default:
				return nil, 0, err
			}
		}
	}
	// A match replaces one waiting slot with two retained slots.
	// The waiting owner's count stays constant.
	l := r.limits
	if r.entries.Len() >= l.entries || peer != nil && len(r.matches) >= l.matches {
		return nil, v3Capacity, nil
	}
	if len(a.slots) >= l.perChannel || peer == nil &&
		(r.ips[a.addr.Addr()] >= l.perIP || r.networks[a.network] >= l.perNetwork) {
		return nil, v3Quota, nil
	}
	return peer, 0, nil
}

func (r *v3Registry) register(
	a *v3Account, op v3Operation, receipt, now time.Time, live *v3Serial,
) (v3Outcome, v3Reply, error) {
	j := a.journal
	if hit, err := j.preflight(now, op, live); err != nil || hit.body.kind != 0 {
		return hit, v3Reply{}, err
	}
	if s := r.waiting[op.rid]; s != nil && s.owner != a {
		other := s.owner.journal.channel
		other.mu.Lock()
		defer other.mu.Unlock()
	}
	// No expensive work or new identifiers for a duplicate or a
	// known refusal. Sample after acquiring the second channel lock.
	now = r.clock.Now()
	if err := r.history.sweep(now); err != nil {
		return v3Outcome{}, v3Reply{}, err
	}
	if !r.current(a, now) {
		return v3Outcome{}, v3Reply{}, errV3Closed
	}
	peer, reason, err := r.target(a, op, now)
	if err != nil {
		return v3Outcome{}, v3Reply{}, err
	}
	var slot *v3Slot
	var match v3Match
	if reason == 0 {
		slot, match, reason, err = r.prepare(a, op, receipt, peer != nil)
		if err != nil {
			return v3Outcome{}, v3Reply{}, err
		}
		now = r.clock.Now()
		if err := r.history.sweep(now); err != nil {
			return v3Outcome{}, v3Reply{}, err
		}
		if !r.current(a, now) {
			return v3Outcome{}, v3Reply{}, errV3Closed
		}
		if reason == 0 {
			var current *v3Slot
			current, reason, err = r.target(a, op, now)
			if err != nil {
				return v3Outcome{}, v3Reply{}, err
			}
			if reason == 0 && current != peer {
				// A reusable target expired during preparation.
				// Leave this request uncommitted and retriable.
				return v3Outcome{}, v3Reply{}, errV3Expired
			}
		}
	}
	var other v3Reply
	result, err := j.apply(now, op, nil, func() (v3Operation, error) {
		if reason != 0 {
			return refusalV3(op.v3Tuple, reason), nil
		}
		if peer != nil {
			other = r.match(slot, peer, match, now)
			return slot.notice.result.body, nil
		}
		return r.install(slot, now)
	})
	return result, other, err
}

// Reserve fresh identifiers before changing either participant.
// An immediate match never creates a second waiting lease.
func (r *v3Registry) prepare(
	a *v3Account, op v3Operation, receipt time.Time, immediate bool,
) (*v3Slot, v3Match, byte, error) {
	id, err := randomIDV3()
	ref := v3Ref{value: id}
	if err != nil || r.refs[ref] {
		return nil, v3Match{}, 0, errV3Key
	}
	s := &v3Slot{owner: a, serial: v3Serial{
		journal: a.journal, origin: op, ref: ref, number: 1,
	}}
	if immediate {
		id, err = randomIDV3()
		m := v3Match{value: id}
		if err != nil || r.matches[m] != 0 {
			return nil, v3Match{}, 0, errV3Key
		}
		return s, m, 0, nil
	}
	c := a.journal.channel
	hard := c.start.Add(time.Duration(c.limits.age) * time.Second)
	s.lease, err = r.limits.lease.prepare(receipt, hard, op)
	switch {
	case errors.Is(err, invitation.ErrExpired):
		return nil, v3Match{}, v3Expired, nil
	case errors.Is(err, invitation.ErrClock):
		if receipt.Unix() >= 0 && op.created > uint64(receipt.Unix()) {
			return nil, v3Match{}, v3Invalid, nil
		}
	}
	return s, v3Match{}, 0, err
}

func (r *v3Registry) install(s *v3Slot, now time.Time) (v3Operation, error) {
	t := s.serial.origin.v3Tuple
	g, err := s.lease.grant(now)
	if errors.Is(err, errV3Lease) || errors.Is(err, invitation.ErrExpired) {
		s.lease.retire()
		return refusalV3(t, v3Expired), nil
	}
	if err != nil {
		return v3Operation{}, err
	}
	if r.instances[g.instance] {
		s.lease.retire()
		return v3Operation{}, errV3Key
	}
	s.grant = g
	r.wait(s)
	return s.registered(t), nil
}

func (r *v3Registry) match(
	fresh, waiting *v3Slot, id v3Match, now time.Time,
) v3Reply {
	capture := func(s, peer *v3Slot) {
		op := s.serial.origin
		m := v3Operation{
			kind: v3Matched, role: op.role, v3Tuple: op.v3Tuple,
			match: id, ref: s.serial.ref, self: s.owner.addr, peer: peer.owner.addr,
			instance: waiting.grant.instance, expiry: waiting.grant.expiry,
		}
		s.notice = &v3Notice{index: -1, result: v3Outcome{
			body: m, committed: now, use: op.use,
		}}
		r.schedule(s, now)
	}
	r.stopWaiting(waiting)
	r.add(fresh)
	r.matches[id] = 2
	capture(waiting, fresh)
	capture(fresh, waiting)
	return v3Reply{
		channel: waiting.owner.journal.channel, result: waiting.notice.result,
	}
}
