package broker

import (
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
)

// RFC011 §8. An unknown outcome (08) belongs to history lookup only.
const (
	invalid byte = iota + 1
	stale
	busy
	unavailable
	expired
	capacity
	rateQuota
)

// Immutable outcomes for the original recipient and, on a new match,
// the waiting party. The sender still has to check eligibility and seal
// each operation under the intended channel. A zero reply sends nothing.
type serviceReply struct {
	redacted
	ticket  *dispatchTicket
	channel *channelState
	result  outcome
	class   opClass
}

type serviceReplies struct {
	redacted
	sender, waiting serviceReply
}

// Process one protected datagram on an already admitted service
// channel. A decoded operation is never accepted from a raw caller.
func (r *registry) receive(
	c *channelState, route wireRoute, wire []byte,
) (serviceReplies, error) {
	if c == nil {
		return serviceReplies{}, errClosed
	}
	return r.ingest(c, route, wire)
}

// Select the account on this specific service and socket generation.
// Only authenticated record handling can expose an operation.
func (s *setupService) record(
	route wireRoute, wire []byte,
) (serviceReplies, error) {
	if route.socket != s.socket || route.local != s.local {
		return serviceReplies{}, errSource
	}
	return s.registry.ingest(nil, route, wire)
}

func (r *registry) ingest(
	expected *channelState, route wireRoute, wire []byte,
) (serviceReplies, error) {
	receipt := r.clock.Now()
	p, err := parse(wire)
	if err != nil {
		return serviceReplies{}, err
	}
	if p.kind != kindRecord {
		return serviceReplies{}, errFlight
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return serviceReplies{}, errClosed
	}
	cost := setupCost{candidateWork: 1}
	err = r.spend(r.clock.Now(), route.remote.Addr(), cost)
	if err != nil {
		return serviceReplies{}, err
	}
	a := r.byID[p.id]
	if a == nil || expected != nil && a.journal.channel != expected {
		return serviceReplies{}, errClosed
	}
	c := a.journal.channel
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.route != route {
		return serviceReplies{}, errSource
	}
	raw, err := c.openLocked(route, wire)
	defer clear(raw)
	if c.keys == nil {
		r.drop(a)
		if err == nil {
			err = errClosed
		}
	}
	if err != nil {
		return serviceReplies{}, err
	}
	op, err := decodeOperation(raw, c2S, 0)
	if err != nil {
		return serviceReplies{}, err
	}
	now := r.clock.Now()
	if now.Before(receipt) {
		r.history.failed = true
		return serviceReplies{}, errClock
	}
	if !r.current(a, now) {
		return serviceReplies{}, errClosed
	}
	if err := r.admit(a, now, op); err != nil {
		return serviceReplies{}, err
	}
	if err := r.history.sweep(now); err != nil {
		return serviceReplies{}, err
	}
	s := a.slots[op.create]
	if s != nil && r.check(s, now) != nil {
		s = nil
	}
	var live *serial
	if s != nil && s.notice != nil {
		if out, handled, err := s.terminal(op); handled {
			if err == nil && op.kind == opAck {
				r.stopDelivery(s)
			}
			out.sender.class = class(op)
			out.sender = r.enqueue(out.sender, now, false)
			return out, err
		}
	} else if s != nil {
		live = &s.serial
	}
	var result outcome
	var other serviceReply
	if op.kind == opRegister {
		result, other, err = r.register(a, op, receipt, now, live)
	} else {
		result, err = a.journal.apply(now, op, live,
			func() (operation, error) {
				return r.mutate(s, op, now)
			})
	}
	if err != nil {
		return serviceReplies{}, err
	}
	primary := serviceReply{channel: c, result: result, class: class(op)}
	issued := r.history.last
	return serviceReplies{
		sender:  r.enqueue(primary, issued, other.channel != nil),
		waiting: r.enqueue(other, issued, true),
	}, nil
}

// Match recovery takes priority over even a cached Registered.
// An ACK stops unsolicited resends for this recipient alone.
func (s *registrationSlot) terminal(
	op operation,
) (serviceReplies, bool, error) {
	m := s.notice.result
	origin := s.serial.origin
	c := s.owner.journal.channel
	switch op.kind {
	case opAck:
		if op.opTuple != origin.opTuple || op.ref != m.body.ref ||
			op.match != m.body.match {
			return serviceReplies{}, true, errAssociation
		}
		s.notice.acked = true
		return serviceReplies{}, true, nil
	case opRegister:
		if op != origin {
			return serviceReplies{}, true, errConflict
		}
		return serviceReplies{sender: serviceReply{channel: c, result: m}}, true, nil
	}
	// A fresh mutation on this exact retired reference can never
	// commit. Leave earlier, possibly committed operations to history.
	_, seen := s.owner.journal.ids[op.operation]
	if !seen && op.ref == s.serial.ref && op.number > s.serial.number {
		stale := outcome{body: refusalFor(op.opTuple, stale)}
		return serviceReplies{
			sender: serviceReply{channel: c, result: stale},
		}, true, nil
	}
	return serviceReplies{}, false, nil
}

func (s *registrationSlot) registered(t opTuple) operation {
	return operation{
		kind: opRegistered, opTuple: t, ref: s.serial.ref,
		self: s.owner.addr, lease: s.grant.seconds,
		instance: s.grant.instance, expiry: s.grant.expiry,
	}
}

func (r *registry) mutate(
	s *registrationSlot, op operation, now time.Time,
) (operation, error) {
	if op.kind == opWithdraw {
		r.remove(s)
		return operation{
			kind: opWithdrawn, opTuple: op.opTuple, ref: op.ref,
		}, nil
	}
	grant, err := s.lease.grant(now)
	if errors.Is(err, errLease) {
		return refusalFor(op.opTuple, expired), nil
	}
	if err != nil {
		return operation{}, err
	}
	s.grant = grant
	return s.registered(op.opTuple), nil
}

// Validate the target and projected charges. Both channels are locked
// when there is a waiting peer. A failed check never evicts a live slot.
func (r *registry) target(
	a *account, op operation, now time.Time,
) (*registrationSlot, byte, error) {
	peer := r.waiting[op.rid]
	if peer != nil && !r.current(peer.owner, now) {
		peer = nil
	}
	if peer != nil {
		if err := r.check(peer, now); err != nil {
			if errors.Is(err, invitation.ErrExpired) &&
				op.use == useOnce && op.role == roleDial &&
				op.instance == peer.grant.instance {
				return nil, expired, nil
			}
			if !errors.Is(err, errExpired) &&
				!errors.Is(err, invitation.ErrExpired) {
				return nil, 0, err
			}
			peer = nil
		}
	}
	if peer == nil {
		if op.use == useOnce && op.role == roleDial {
			return nil, unavailable, nil
		}
	} else {
		existing := peer.serial.origin
		switch {
		case existing.use != op.use:
			return nil, invalid, nil
		case existing.role == op.role:
			return nil, busy, nil
		case peer.owner.addr == a.addr:
			return nil, invalid, nil
		}
		if op.use == useOnce {
			err := peer.lease.offer.CheckDial(now, op.created, op.expiry,
				op.instance.value)
			switch {
			case err == nil:
			case errors.Is(err, invitation.ErrUnavailable):
				return nil, unavailable, nil
			case errors.Is(err, invitation.ErrAcceptance):
				return nil, invalid, nil
			default:
				return nil, 0, err
			}
		}
	}
	// A match replaces one waiting slot with two retained slots.
	// The waiting owner's count stays constant.
	l := r.limits
	if r.entries.Len() >= l.entries || peer != nil && len(r.matches) >= l.matches {
		return nil, capacity, nil
	}
	if len(a.slots) >= l.perChannel || peer == nil &&
		(r.ips[a.addr.Addr()] >= l.perIP || r.networks[a.network] >= l.perNetwork) {
		return nil, rateQuota, nil
	}
	return peer, 0, nil
}

func (r *registry) register(
	a *account, op operation, receipt, now time.Time, live *serial,
) (outcome, serviceReply, error) {
	j := a.journal
	if hit, err := j.preflight(now, op, live); err != nil || hit.body.kind != 0 {
		return hit, serviceReply{}, err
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
		return outcome{}, serviceReply{}, err
	}
	if !r.current(a, now) {
		return outcome{}, serviceReply{}, errClosed
	}
	peer, reason, err := r.target(a, op, now)
	if err != nil {
		return outcome{}, serviceReply{}, err
	}
	var slot *registrationSlot
	var match matchID
	if reason == 0 {
		slot, match, reason, err = r.prepare(a, op, receipt, peer != nil)
		if err != nil {
			return outcome{}, serviceReply{}, err
		}
		now = r.clock.Now()
		if err := r.history.sweep(now); err != nil {
			return outcome{}, serviceReply{}, err
		}
		if !r.current(a, now) {
			return outcome{}, serviceReply{}, errClosed
		}
		if reason == 0 {
			var current *registrationSlot
			current, reason, err = r.target(a, op, now)
			if err != nil {
				return outcome{}, serviceReply{}, err
			}
			if reason == 0 && current != peer {
				// A reusable target expired during preparation.
				// Leave this request uncommitted and retriable.
				return outcome{}, serviceReply{}, errExpired
			}
		}
	}
	var other serviceReply
	result, err := j.apply(now, op, nil, func() (operation, error) {
		if reason != 0 {
			return refusalFor(op.opTuple, reason), nil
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
func (r *registry) prepare(
	a *account, op operation, receipt time.Time, immediate bool,
) (*registrationSlot, matchID, byte, error) {
	id, err := randomID()
	ref := registrationRef{value: id}
	if err != nil || r.refs[ref] {
		return nil, matchID{}, 0, errKey
	}
	s := &registrationSlot{owner: a, serial: serial{
		journal: a.journal, origin: op, ref: ref, number: 1,
	}}
	if immediate {
		id, err = randomID()
		m := matchID{value: id}
		if err != nil || r.matches[m] != 0 {
			return nil, matchID{}, 0, errKey
		}
		return s, m, 0, nil
	}
	c := a.journal.channel
	hard := c.start.Add(time.Duration(c.limits.age) * time.Second)
	s.lease, err = r.limits.lease.prepare(receipt, hard, op)
	switch {
	case errors.Is(err, invitation.ErrExpired):
		return nil, matchID{}, expired, nil
	case errors.Is(err, invitation.ErrClock):
		if receipt.Unix() >= 0 && op.created > uint64(receipt.Unix()) {
			return nil, matchID{}, invalid, nil
		}
	}
	return s, matchID{}, 0, err
}

func (r *registry) install(
	s *registrationSlot, now time.Time,
) (operation, error) {
	t := s.serial.origin.opTuple
	g, err := s.lease.grant(now)
	if errors.Is(err, errLease) || errors.Is(err, invitation.ErrExpired) {
		s.lease.retire()
		return refusalFor(t, expired), nil
	}
	if err != nil {
		return operation{}, err
	}
	if r.instances[g.instance] {
		s.lease.retire()
		return operation{}, errKey
	}
	s.grant = g
	r.wait(s)
	return s.registered(t), nil
}

func (r *registry) match(
	fresh, waiting *registrationSlot, id matchID, now time.Time,
) serviceReply {
	capture := func(s, peer *registrationSlot) {
		op := s.serial.origin
		m := operation{
			kind: opMatched, role: op.role, opTuple: op.opTuple,
			match: id, ref: s.serial.ref, self: s.owner.addr, peer: peer.owner.addr,
			instance: waiting.grant.instance, expiry: waiting.grant.expiry,
		}
		s.notice = &matchNotice{index: -1, result: outcome{
			body: m, committed: now, use: op.use,
		}}
		r.schedule(s, now)
	}
	r.stopWaiting(waiting)
	r.add(fresh)
	r.matches[id] = 2
	capture(waiting, fresh)
	capture(fresh, waiting)
	return serviceReply{
		channel: waiting.owner.journal.channel, result: waiting.notice.result,
	}
}
