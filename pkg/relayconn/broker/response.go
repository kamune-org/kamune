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
type v3Event struct {
	v3Redacted
	handle   *v3Handle
	ack      *v3Acknowledgment
	delivery v3Delivery
	response v3Operation
	decision v3Decision
}

type v3Acknowledgment struct {
	v3Redacted
	create uint64
}

type v3Receipt struct {
	v3Redacted
	pending *v3Acknowledgment
	end     time.Time
	assoc   v3Association
}

func (o *v3ClientOwner) forgetOldest() {
	e := o.receipts.Front()
	v := o.receipts.Remove(e).(*v3Receipt)
	delete(o.late, v.assoc.register.create)
	*v = v3Receipt{}
}

func (o *v3ClientOwner) expire(now time.Time) {
	for o.receipts.Len() > 0 {
		if now.Before(o.receipts.Front().Value.(*v3Receipt).end) {
			break
		}
		o.forgetOldest()
	}
}

func (o *v3ClientOwner) remember(a v3Association, now time.Time) {
	o.expire(now)
	if o.receipts.Len() == v3HandleLimit {
		o.forgetOldest()
	}
	a.register.rid = v3RID{}
	a.current = v3Operation{}
	v := &v3Receipt{end: now.Add(v3MatchWait), assoc: a}
	o.late[a.register.create] = o.receipts.PushBack(v)
}

// Called after full validation against the original association.
// Freeze even a late first result so a conflicting repeat cannot
// change the address, match ID, reference or invitation acceptance.
func (o *v3ClientOwner) receipt(op v3Operation) *v3Acknowledgment {
	v := o.late[op.create].Value.(*v3Receipt)
	a := &v.assoc
	a.ref, a.match, a.peer = op.ref, op.match, op.peer
	a.instance, a.expiry = op.instance, op.expiry
	v.pending = &v3Acknowledgment{create: op.create}
	o.signal()
	return v.pending
}

func (o *v3ClientOwner) acknowledge(
	ticket *v3Acknowledgment,
) (v3Handoff, error) {
	return o.ackWrite(nil, ticket)
}

func (o *v3ClientOwner) ackWrite(
	w *v3BrokerWriter, ticket *v3Acknowledgment,
) (v3Handoff, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	return o.ackLocked(w, ticket)
}

func (o *v3ClientOwner) ackLocked(
	w *v3BrokerWriter, ticket *v3Acknowledgment,
) (v3Handoff, error) {
	c := o.c
	if err := o.check(); err != nil {
		return v3Handoff{}, err
	}
	if err := o.canWrite(w); err != nil {
		return v3Handoff{}, err
	}
	if ticket == nil || o.late[ticket.create] == nil {
		return v3Handoff{}, errV3Association
	}
	v := o.late[ticket.create].Value.(*v3Receipt)
	if v.pending != ticket {
		return v3Handoff{}, errV3Association
	}
	v.pending = nil
	if !c.clock.Now().Before(v.end) {
		return v3Handoff{}, errV3Expired
	}
	a := &v.assoc
	op := v3Operation{
		kind: v3Ack, v3Tuple: a.register.v3Tuple, ref: a.ref, match: a.match,
	}
	if !a.accepts(c.id, op) || !a.addresses.permits(a.self, a.peer) {
		return v3Handoff{}, errV3Association
	}
	return o.seal(w, op, a.register.use, func(at time.Time) error {
		if !at.Before(v.end) {
			return errV3Expired
		}
		return nil
	})
}

// Authenticate the whole record before using any operation field for
// lookup. Original use comes from the handle, never the wire length.
func (o *v3ClientOwner) receive(
	route v3Route, wire []byte,
) (v3Event, error) {
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	return o.receiveLocked(route, wire)
}

func (o *v3ClientOwner) receiveLocked(
	route v3Route, wire []byte,
) (v3Event, error) {
	c := o.c
	if err := o.check(); err != nil {
		return v3Event{}, err
	}
	raw, err := c.openLocked(route, wire)
	defer clear(raw)
	if err != nil {
		return v3Event{}, err
	}
	if c.keys == nil {
		return v3Event{}, errV3Closed
	}
	if len(raw) < v3Prefix {
		return v3Event{}, errV3Operation
	}
	tuple := tupleV3(raw)
	t := o.live[tuple.create]
	var a *v3Association
	if t != nil {
		a = &t.change.reg.assoc
	} else if e := o.late[tuple.create]; e != nil && raw[0] == v3Matched {
		a = &e.Value.(*v3Receipt).assoc
	} else {
		return v3Event{}, errV3Association
	}
	if readAddressV3(c.observed[:]) != a.self {
		return v3Event{}, errV3Association
	}
	op, err := a.check(c.id, raw, v3S2C)
	now, authErr := o.authorize(c.clock.Now(), c.active)
	if authErr != nil {
		return v3Event{}, authErr
	}
	if !c.limits.live(c.start, c.active, now) {
		c.retire()
		return v3Event{}, errV3Closed
	}
	if t != nil && o.lostRoute(t, now) {
		// Local cancellation may already have removed a request in
		// flight. Only an authenticated match still earns an ACK.
		if err != nil || op.kind != v3Matched {
			return v3Event{}, err
		}
		t = o.live[tuple.create]
	}
	if err != nil {
		// An unsupported code has a specified terminal action. Keep
		// the codec strict and require the complete pending tuple.
		if t != nil && len(raw) == v3Prefix+1 && raw[0] == v3Refused &&
			(raw[v3Prefix] == 0 || raw[v3Prefix] > v3Unknown) &&
			tuple == a.current.v3Tuple {
			if t.change.check(now) != nil {
				o.finish(t, now, errV3Uncertain, true)
			} else if !t.change.reg.sent.IsZero() {
				t.handle.answer(v3Operation{kind: v3Refused, reason: raw[v3Prefix]})
				o.finish(t, now, errV3Operation, false)
			}
		}
		return v3Event{}, err
	}
	if t == nil {
		o.expire(now)
		if o.late[op.create] == nil {
			return v3Event{}, errV3Expired
		}
		return v3Event{ack: o.receipt(op)}, nil
	}
	if op.kind == v3Matched {
		return o.deliver(t, op, now)
	}
	return o.resolve(t, op, now)
}

func (o *v3ClientOwner) deliver(
	t *v3Task, op v3Operation, now time.Time,
) (v3Event, error) {
	var event v3Event
	m := t.change
	var cause error
	if m.closing {
		cause = errV3Uncertain
	} else {
		cutoff := m.reg.wait
		d, err := m.reg.matched(now, o.c.id, op)
		if g := t.handle.pair; g != nil && err == nil {
			// matched has validated and consumed the exact tuple.
			// Decide replacement before making this result visible.
			at, lost := g.path.accept(o, op, now, cutoff)
			if lost != nil {
				o.finish(t, now, errV3Uncertain, true)
				return v3Event{ack: o.receipt(op)}, nil
			}
			now, d.accepted = at, at
		}
		if err == nil {
			d.inviter = t.inviter
			o.retain(t, op, d)
			if t.handle.pair == nil {
				event.handle, event.response, event.delivery = t.handle, op, d
			}
		} else if errors.Is(err, errV3Expired) ||
			errors.Is(err, invitation.ErrExpired) {
			cause = errV3Uncertain
		} else {
			if m.reg.wait.IsZero() {
				o.finish(t, now, err, false)
			}
			return v3Event{}, err
		}
	}
	o.finish(t, now, cause, true)
	event.ack = o.receipt(op)
	return event, nil
}

func (o *v3ClientOwner) resolve(
	t *v3Task, op v3Operation, now time.Time,
) (v3Event, error) {
	m := t.change
	d, err := m.resolve(now, o.c.id, op, o.loss, rand.N(o.renewal+1))
	if err != nil {
		if m.reg.wait.IsZero() {
			o.finish(t, now, errV3Uncertain, true)
		}
		return v3Event{}, err
	}
	if m.reg.wait.IsZero() {
		t.handle.answer(op)
		var cause error
		remember := false
		if op.kind == v3Refused {
			cause = errV3Denied
			remember = m.reg.assoc.current.kind != v3Register
			if op.reason == v3Unknown {
				remember, cause = true, errV3Uncertain
			}
		}
		o.finish(t, now, cause, remember)
	} else {
		t.handle.notify()
		o.signal()
	}
	if t.handle.pair != nil {
		return v3Event{}, nil
	}
	return v3Event{handle: t.handle, response: op, decision: d}, nil
}
