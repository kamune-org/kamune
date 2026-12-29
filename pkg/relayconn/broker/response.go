package broker

import (
	"errors"
	"math/rand/v2"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
)

// A handle is returned only for an originating live registration.
// Duplicate and late matches can produce a single-use acknowledgment
// permission. They cannot produce another path or move a deadline.
type channelEvent struct {
	redacted
	handle   *registrationHandle
	ack      *acknowledgment
	delivery matchDelivery
	response operation
	decision operationDecision
}

type acknowledgment struct {
	redacted
	create uint64
}

type deliveryReceipt struct {
	redacted
	pending *acknowledgment
	end     time.Time
	assoc   association
}

func (o *clientOwner) forgetOldest() {
	e := o.receipts.Front()
	v := o.receipts.Remove(e).(*deliveryReceipt)
	delete(o.late, v.assoc.register.create)
	*v = deliveryReceipt{}
}

func (o *clientOwner) expire(now time.Time) {
	for o.receipts.Len() > 0 {
		if now.Before(o.receipts.Front().Value.(*deliveryReceipt).end) {
			break
		}
		o.forgetOldest()
	}
}

func (o *clientOwner) remember(a association, now time.Time) {
	o.expire(now)
	if o.receipts.Len() == handleLimit {
		o.forgetOldest()
	}
	a.register.rid = routingID{}
	a.current = operation{}
	v := &deliveryReceipt{end: now.Add(matchWait), assoc: a}
	o.late[a.register.create] = o.receipts.PushBack(v)
}

// Called after full validation against the original association.
// Freeze even a late first result so a conflicting repeat cannot
// change the address, match ID, reference or invitation acceptance.
func (o *clientOwner) receipt(op operation) *acknowledgment {
	v := o.late[op.create].Value.(*deliveryReceipt)
	a := &v.assoc
	a.ref, a.match, a.peer = op.ref, op.match, op.peer
	a.instance, a.expiry = op.instance, op.expiry
	v.pending = &acknowledgment{create: op.create}
	o.signal()
	return v.pending
}

func (o *clientOwner) acknowledge(
	ticket *acknowledgment,
) (recordHandoff, error) {
	return o.ackWrite(nil, ticket)
}

func (o *clientOwner) ackWrite(
	w *brokerWriter, ticket *acknowledgment,
) (recordHandoff, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	return o.ackLocked(w, ticket)
}

func (o *clientOwner) ackLocked(
	w *brokerWriter, ticket *acknowledgment,
) (recordHandoff, error) {
	c := o.c
	if err := o.check(); err != nil {
		return recordHandoff{}, err
	}
	if err := o.canWrite(w); err != nil {
		return recordHandoff{}, err
	}
	if ticket == nil || o.late[ticket.create] == nil {
		return recordHandoff{}, errAssociation
	}
	v := o.late[ticket.create].Value.(*deliveryReceipt)
	if v.pending != ticket {
		return recordHandoff{}, errAssociation
	}
	v.pending = nil
	if !c.clock.Now().Before(v.end) {
		return recordHandoff{}, errExpired
	}
	a := &v.assoc
	op := operation{
		kind: opAck, opTuple: a.register.opTuple, ref: a.ref, match: a.match,
	}
	if !a.accepts(c.id, op) || !a.addresses.permits(a.self, a.peer) {
		return recordHandoff{}, errAssociation
	}
	return o.seal(w, op, a.register.use, func(at time.Time) error {
		if !at.Before(v.end) {
			return errExpired
		}
		return nil
	})
}

// Authenticate the whole record before using any operation field for
// lookup. Original use comes from the handle, never the wire length.
func (o *clientOwner) receive(
	route wireRoute, wire []byte,
) (channelEvent, error) {
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	return o.receiveLocked(route, wire)
}

func (o *clientOwner) receiveLocked(
	route wireRoute, wire []byte,
) (channelEvent, error) {
	c := o.c
	if err := o.check(); err != nil {
		return channelEvent{}, err
	}
	raw, err := c.openLocked(route, wire)
	defer clear(raw)
	if err != nil {
		return channelEvent{}, err
	}
	if c.keys == nil {
		return channelEvent{}, errClosed
	}
	if len(raw) < operationPrefix {
		return channelEvent{}, errOperation
	}
	tuple := parseTuple(raw)
	t := o.live[tuple.create]
	var a *association
	if t != nil {
		a = &t.change.reg.assoc
	} else if e := o.late[tuple.create]; e != nil && raw[0] == opMatched {
		a = &e.Value.(*deliveryReceipt).assoc
	} else {
		return channelEvent{}, errAssociation
	}
	if readAddress(c.observed[:]) != a.self {
		return channelEvent{}, errAssociation
	}
	op, err := a.check(c.id, raw, s2C)
	now, authErr := o.authorize(c.clock.Now(), c.active)
	if authErr != nil {
		return channelEvent{}, authErr
	}
	if !c.limits.live(c.start, c.active, now) {
		c.retire()
		return channelEvent{}, errClosed
	}
	if t != nil && o.lostRoute(t, now) {
		// Local cancellation may already have removed a request in
		// flight. Only an authenticated match still earns an ACK.
		if err != nil || op.kind != opMatched {
			return channelEvent{}, err
		}
		t = o.live[tuple.create]
	}
	if err != nil {
		// An unsupported code has a specified terminal action. Keep
		// the codec strict and require the complete pending tuple.
		if t != nil && len(raw) == operationPrefix+1 && raw[0] == opRefused &&
			(raw[operationPrefix] == 0 || raw[operationPrefix] > unknown) &&
			tuple == a.current.opTuple {
			if t.change.check(now) != nil {
				o.finish(t, now, errUncertain, true)
			} else if !t.change.reg.sent.IsZero() {
				t.handle.answer(operation{kind: opRefused, reason: raw[operationPrefix]})
				o.finish(t, now, errOperation, false)
			}
		}
		return channelEvent{}, err
	}
	if t == nil {
		o.expire(now)
		if o.late[op.create] == nil {
			return channelEvent{}, errExpired
		}
		return channelEvent{ack: o.receipt(op)}, nil
	}
	if op.kind == opMatched {
		return o.deliver(t, op, now)
	}
	return o.resolve(t, op, now)
}

func (o *clientOwner) deliver(
	t *task, op operation, now time.Time,
) (channelEvent, error) {
	var event channelEvent
	m := t.change
	var cause error
	if m.closing {
		cause = errUncertain
	} else {
		cutoff := m.reg.wait
		d, err := m.reg.matched(now, o.c.id, op)
		if g := t.handle.pair; g != nil && err == nil {
			// matched has validated and consumed the exact tuple.
			// Decide replacement before making this result visible.
			at, lost := g.path.accept(o, op, now, cutoff)
			if lost != nil {
				o.finish(t, now, errUncertain, true)
				return channelEvent{ack: o.receipt(op)}, nil
			}
			now, d.accepted = at, at
		}
		if err == nil {
			d.inviter = t.inviter
			o.retain(t, op, d)
			if t.handle.pair == nil {
				event.handle, event.response, event.delivery = t.handle, op, d
			}
		} else if errors.Is(err, errExpired) ||
			errors.Is(err, invitation.ErrExpired) {
			cause = errUncertain
		} else {
			if m.reg.wait.IsZero() {
				o.finish(t, now, err, false)
			}
			return channelEvent{}, err
		}
	}
	o.finish(t, now, cause, true)
	event.ack = o.receipt(op)
	return event, nil
}

func (o *clientOwner) resolve(
	t *task, op operation, now time.Time,
) (channelEvent, error) {
	m := t.change
	d, err := m.resolve(now, o.c.id, op, o.loss, rand.N(o.renewal+1))
	if err != nil {
		if m.reg.wait.IsZero() {
			o.finish(t, now, errUncertain, true)
		}
		return channelEvent{}, err
	}
	if m.reg.wait.IsZero() {
		t.handle.answer(op)
		var cause error
		remember := false
		if op.kind == opRefused {
			cause = errDenied
			remember = m.reg.assoc.current.kind != opRegister
			if op.reason == unknown {
				remember, cause = true, errUncertain
			}
		}
		o.finish(t, now, cause, remember)
	} else {
		t.handle.notify()
		o.signal()
	}
	if t.handle.pair != nil {
		return channelEvent{}, nil
	}
	return channelEvent{handle: t.handle, response: op, decision: d}, nil
}
