package broker

import (
	"errors"
	"math"
	"time"
)

// The client owns both counters for the entire channel. Never reset
// them after a failed handoff or a completed registration. An ACK
// echoes its original tuple without calling either allocator.
type operationCounters struct {
	create, operation uint64
}

func (c *operationCounters) createTuple() (opTuple, error) {
	if c.create == math.MaxUint64 || c.operation == math.MaxUint64 {
		return opTuple{}, errExhausted
	}
	c.create++
	c.operation++
	return opTuple{c.create, 1, c.operation}, nil
}

func (c *operationCounters) next(prev opTuple) (opTuple, error) {
	if prev.number == math.MaxUint64 || c.operation == math.MaxUint64 {
		return opTuple{}, errExhausted
	}
	c.operation++
	return opTuple{prev.create, prev.number + 1, c.operation}, nil
}

const refusalRetries = 3

// One serialized client mutation at a time. A live registration with
// no pending request may have a renewal or a withdrawal due. Losing a
// reply never authorizes another mutation, even after all backoffs.
type mutation struct {
	redacted
	reg     *registration
	retryAt time.Time
	losses  uint8
	denials uint8
	closing bool
}

func newMutation(r *registration, jitter uint8) *mutation {
	m := &mutation{reg: r}
	m.schedule(r.sent, jitter)
	return m
}

func (m *mutation) schedule(now time.Time, jitter uint8) {
	m.retryAt = time.Time{}
	if m.losses < maxRetries {
		m.retryAt = now.Add(retryDelay(m.losses, jitter))
	}
}

// Do not clear the withdrawal clocks when stopping local delivery.
// A pending mutation without an outcome cannot be overtaken. Report
// remote cancellation as uncertain in that case.
func (m *mutation) cancel(now time.Time) bool {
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

func (m *mutation) check(now time.Time) error {
	r := m.reg
	if err := r.check(now); err != nil {
		return err
	}
	if r.sent.IsZero() {
		m.retryAt = time.Time{}
	}
	if m.closing && r.lease.IsZero() {
		r.stop()
		return errLease
	}
	return nil
}

// Select at most one request. The owner must seal it immediately and
// call sent at the final handoff under the same lock. Return zero when
// waiting for a reply, a renewal deadline or a committed match.
func (m *mutation) due(
	now time.Time, ids *operationCounters,
) (operation, error) {
	if err := m.check(now); err != nil {
		return operation{}, err
	}
	r := m.reg
	if !r.sent.IsZero() {
		if m.retryAt.IsZero() || now.Before(m.retryAt) {
			return operation{}, nil
		}
		return r.retry(now)
	}
	if r.renew.IsZero() || now.Before(r.renew) {
		return operation{}, nil
	}
	t, err := ids.next(r.assoc.current.opTuple)
	if err != nil {
		return operation{}, err
	}
	op := operation{kind: opRefresh, opTuple: t, ref: r.assoc.ref}
	if m.closing {
		op.kind = opWithdraw
	}
	return op, nil
}

func (m *mutation) sent(
	now time.Time, op operation, jitter uint8,
) error {
	if err := m.check(now); err != nil {
		return err
	}
	r := m.reg
	switch {
	case !r.sent.IsZero():
		if m.retryAt.IsZero() || now.Before(m.retryAt) ||
			op != r.assoc.current {
			return errAssociation
		}
		m.losses++
	case m.closing:
		a := &r.assoc
		if r.renew.IsZero() || now.Before(r.renew) ||
			op.kind != opWithdraw || op.create != a.register.create ||
			op.number != a.current.number+1 || op.ref != a.ref ||
			op.operation <= a.current.operation {
			return errAssociation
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

type operationDecision struct {
	redacted
	after  time.Duration
	reason byte
}

// Only the current authenticated mutation can close its own retry
// timer. A one-time dial cannot become a renewable registration.
// Match delivery is handled separately against the creation tuple.
func (m *mutation) resolve(
	now time.Time, channel wireID, o operation, loss, renewal uint8,
) (operationDecision, error) {
	if err := m.check(now); err != nil {
		return operationDecision{}, err
	}
	r := m.reg
	if r.sent.IsZero() || !r.assoc.accepts(channel, o) {
		return operationDecision{}, errAssociation
	}
	switch o.kind {
	case opRegistered:
		reg := r.assoc.register
		if reg.use == useOnce && reg.role == roleDial {
			return operationDecision{}, errOperation
		}
		err := r.registered(now, channel, o, renewal)
		if err == nil || errors.Is(err, errLease) {
			m.retryAt = time.Time{}
			m.denials = 0
		}
		return operationDecision{}, err
	case opWithdrawn:
		r.stop()
		m.retryAt = time.Time{}
		return operationDecision{}, nil
	case opRefused:
		r.sent, m.retryAt = time.Time{}, time.Time{}
		return m.refused(now, o.reason, loss), nil
	default:
		return operationDecision{}, errOperation
	}
}

func (m *mutation) refused(
	now time.Time, reason, jitter uint8,
) operationDecision {
	d := operationDecision{reason: reason}
	r := m.reg
	a := &r.assoc
	transient := reason == capacity || reason == rateQuota
	if a.current.kind == opRegister {
		// Only the outer owner can start another eligible route.
		// No refusal proves that a one-time listener is still live.
		if !r.paired() && a.register.use == useReusable &&
			(transient || reason == busy || reason == unavailable) {
			d.after = retryDelay(0, jitter)
		}
	} else if !r.paired() && transient && m.denials < refusalRetries {
		delay := retryDelay(m.denials, jitter)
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
	if a.current.kind == opRefresh && (reason == stale || transient) {
		r.endLease()
	} else {
		r.stop()
	}
	return d
}
