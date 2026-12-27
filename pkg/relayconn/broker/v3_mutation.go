package broker

import (
	"errors"
	"math"
	"time"
)

// The client owns both counters for the entire channel. Never reset
// them after a failed handoff or a completed registration. An ACK
// echoes its original tuple without calling either allocator.
type v3Counters struct {
	create, operation uint64
}

func (c *v3Counters) createTuple() (v3Tuple, error) {
	if c.create == math.MaxUint64 || c.operation == math.MaxUint64 {
		return v3Tuple{}, errV3Exhausted
	}
	c.create++
	c.operation++
	return v3Tuple{c.create, 1, c.operation}, nil
}

func (c *v3Counters) next(prev v3Tuple) (v3Tuple, error) {
	if prev.number == math.MaxUint64 || c.operation == math.MaxUint64 {
		return v3Tuple{}, errV3Exhausted
	}
	c.operation++
	return v3Tuple{prev.create, prev.number + 1, c.operation}, nil
}

const v3RefusalRetries = 3

// One serialized client mutation at a time. A live registration with
// no pending request may have a renewal or a withdrawal due. Losing a
// reply never authorizes another mutation, even after all backoffs.
type v3Mutation struct {
	v3Redacted
	reg     *v3Registration
	retryAt time.Time
	losses  uint8
	denials uint8
	closing bool
}

func newMutationV3(r *v3Registration, jitter uint8) *v3Mutation {
	m := &v3Mutation{reg: r}
	m.schedule(r.sent, jitter)
	return m
}

func (m *v3Mutation) schedule(now time.Time, jitter uint8) {
	m.retryAt = time.Time{}
	if m.losses < v3MaxRetries {
		m.retryAt = now.Add(retryDelayV3(m.losses, jitter))
	}
}

// Do not clear the withdrawal clocks when stopping local delivery.
// A pending mutation without an outcome cannot be overtaken. Report
// remote cancellation as uncertain in that case.
func (m *v3Mutation) cancel(now time.Time) bool {
	if m.closing {
		return false
	}
	m.closing = true
	r := m.reg
	if r.check(now) != nil || r.lease.IsZero() || !r.sent.IsZero() {
		r.stop()
		m.retryAt = time.Time{}
		return false
	}
	m.denials = 0
	r.renew = now
	return true
}

func (m *v3Mutation) check(now time.Time) error {
	r := m.reg
	if err := r.check(now); err != nil {
		return err
	}
	if r.sent.IsZero() {
		m.retryAt = time.Time{}
	}
	if m.closing && r.lease.IsZero() {
		r.stop()
		return errV3Lease
	}
	return nil
}

// Select at most one request. The owner must seal it immediately and
// call sent at the final handoff under the same lock. Return zero when
// waiting for a reply, a renewal deadline or a committed match.
func (m *v3Mutation) due(
	now time.Time, ids *v3Counters,
) (v3Operation, error) {
	if err := m.check(now); err != nil {
		return v3Operation{}, err
	}
	r := m.reg
	if !r.sent.IsZero() {
		if m.retryAt.IsZero() || now.Before(m.retryAt) {
			return v3Operation{}, nil
		}
		return r.retry(now)
	}
	if r.renew.IsZero() || now.Before(r.renew) {
		return v3Operation{}, nil
	}
	t, err := ids.next(r.assoc.current.v3Tuple)
	if err != nil {
		return v3Operation{}, err
	}
	op := v3Operation{kind: v3Refresh, v3Tuple: t, ref: r.assoc.ref}
	if m.closing {
		op.kind = v3Withdraw
	}
	return op, nil
}

func (m *v3Mutation) sent(
	now time.Time, op v3Operation, jitter uint8,
) error {
	if err := m.check(now); err != nil {
		return err
	}
	r := m.reg
	switch {
	case !r.sent.IsZero():
		if m.retryAt.IsZero() || now.Before(m.retryAt) ||
			op != r.assoc.current {
			return errV3Association
		}
		m.losses++
	case m.closing:
		a := &r.assoc
		if r.renew.IsZero() || now.Before(r.renew) ||
			op.kind != v3Withdraw || op.create != a.register.create ||
			op.number != a.current.number+1 || op.ref != a.ref ||
			op.operation <= a.current.operation {
			return errV3Association
		}
		a.current, r.sent, r.renew = op, now, time.Time{}
		m.losses = 0
	default:
		if err := r.refresh(now, op); err != nil {
			return err
		}
		m.losses = 0
	}
	m.schedule(now, jitter)
	return nil
}

type v3Decision struct {
	v3Redacted
	after  time.Duration
	reason byte
}

// Only the current authenticated mutation can close its own retry
// timer. A one-time dial cannot become a renewable registration.
// Match delivery is handled separately against the creation tuple.
func (m *v3Mutation) resolve(
	now time.Time, channel v3ID, o v3Operation, loss, renewal uint8,
) (v3Decision, error) {
	if err := m.check(now); err != nil {
		return v3Decision{}, err
	}
	r := m.reg
	if r.sent.IsZero() || !r.assoc.accepts(channel, o) {
		return v3Decision{}, errV3Association
	}
	switch o.kind {
	case v3Registered:
		reg := r.assoc.register
		if reg.use == v3Once && reg.role == v3Dial {
			return v3Decision{}, errV3Operation
		}
		err := r.registered(now, channel, o, renewal)
		if err == nil || errors.Is(err, errV3Lease) {
			m.retryAt = time.Time{}
			m.denials = 0
		}
		return v3Decision{}, err
	case v3Withdrawn:
		r.stop()
		m.retryAt = time.Time{}
		return v3Decision{}, nil
	case v3Refused:
		r.sent, m.retryAt = time.Time{}, time.Time{}
		return m.refused(now, o.reason, loss), nil
	default:
		return v3Decision{}, errV3Operation
	}
}

func (m *v3Mutation) refused(
	now time.Time, reason, jitter uint8,
) v3Decision {
	d := v3Decision{reason: reason}
	r := m.reg
	a := &r.assoc
	transient := reason == v3Capacity || reason == v3Quota
	if a.current.kind == v3Register {
		// Only the outer owner can start another eligible route.
		// No refusal proves that a one-time listener is still live.
		if !r.paired() && a.register.use == v3Reuse &&
			(transient || reason == v3Busy || reason == v3Unavailable) {
			d.after = retryDelayV3(0, jitter)
		}
	} else if !r.paired() && transient && m.denials < v3RefusalRetries {
		delay := retryDelayV3(m.denials, jitter)
		if when := now.Add(delay); when.Before(r.lease) {
			m.denials++
			r.renew = when
			d.after = delay
			return d
		}
	}
	// A stale renewal can race an earlier match. Its refusal says
	// nothing about that creation's outcome. Stop renewing and keep
	// that delivery window. An explicit 08 ends the attempt.
	if a.current.kind == v3Refresh && (reason == v3Stale || transient) {
		r.endLease()
	} else {
		r.stop()
	}
	return d
}
