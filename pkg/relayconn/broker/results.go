package broker

import (
	"context"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
)

// The serialized client owns all results. Only the automatic test
// driver installs a book on an unused channel. A live registration
// reserves one result slot. ACK-only receipts use a separate budget.
type registrationResults struct {
	redacted
	waiting  map[*registrationHandle]localMatch
	alarm    chan struct{}
	ended    chan struct{}
	launches int
}

func newResults() *registrationResults {
	return &registrationResults{
		waiting: make(map[*registrationHandle]localMatch),
		alarm:   make(chan struct{}, 1), ended: make(chan struct{}),
	}
}

// End pending admission at the start of orderly shutdown or at
// channel retirement, whichever happens first. The broker remains
// usable only to settle outstanding requests.
func (o *clientOwner) stopAdmission() {
	if !o.draining && o.results != nil {
		close(o.results.ended)
	}
	o.draining = true
}

type matchReport struct {
	redacted
	book                         *registrationResults
	self                         *registrationHandle
	changed                      chan struct{}
	end                          terminalResult
	published, canceled, expired bool
}

// Settlement is separate from both local cancellation and possession
// of a match. A refusal to withdraw cannot confirm remote cancellation.
type terminalResult struct {
	redacted
	cause                     error
	request, response, reason byte
	complete                  bool
}

type handleState struct {
	redacted
	changed                      <-chan struct{}
	lease                        time.Time
	end                          terminalResult
	canceled, available, expired bool
}

// A first timely match has its own deadline. No token, link, RID or
// mutable eligibility lookup belongs in the captured constraints.
type localMatch struct {
	redacted
	pair     *routeGuard
	delivery matchDelivery
	until    time.Time
	route    wireRoute
	response operation
	channel  wireID
	use      byte
}

func (o *clientOwner) full() bool {
	n := len(o.live)
	if o.results != nil {
		o.expireMatches(o.c.clock.Now())
		n += len(o.results.waiting) + o.results.launches
	}
	return n >= handleLimit
}

func (o *clientOwner) tracks(h *registrationHandle) bool {
	return o.results != nil && h != nil && h.report != nil &&
		h.report.book == o.results && h.report.self == h
}

// Return a new generation for each status change. Closing wakes every
// waiter without retaining events or requiring a consuming reader.
func (h *registrationHandle) notify() {
	if r := h.report; r != nil {
		close(r.changed)
		r.changed = make(chan struct{})
	}
}

func (h *registrationHandle) answer(op operation) {
	if r := h.report; r != nil {
		r.end.response, r.end.reason = op.kind, op.reason
	}
}

func (t *task) settle(cause error) {
	h := t.handle
	if r := h.report; r != nil {
		if t.change.closing && r.end.response != opWithdrawn &&
			!errors.Is(cause, errUncertain) {
			cause = errors.Join(errUncertain, cause)
		}
		r.end.complete, r.end.cause = true, cause
		r.end.request = t.change.reg.assoc.current.kind
		if r.end.response == opMatched {
			r.end.request = opRegister
		}
		h.notify()
	}
	h.finish(cause)
	h.settled <- cause
}

func (o *clientOwner) retain(t *task, op operation, d matchDelivery) {
	h := t.handle
	if !o.tracks(h) {
		return
	}
	end := d.accepted.Add(10 * time.Second)
	if !d.discovery.IsZero() && d.discovery.Before(end) {
		end = d.discovery
	}
	o.results.waiting[h] = localMatch{
		pair:     h.pair,
		delivery: d, response: op, until: end, route: o.route, channel: o.c.id,
		use: t.change.reg.assoc.register.use,
	}
	h.answer(op)
}

func (o *clientOwner) abandon(h *registrationHandle) bool {
	if !o.tracks(h) {
		return false
	}
	if _, ok := o.results.waiting[h]; !ok {
		return false
	}
	delete(o.results.waiting, h)
	h.pair.release()
	h.notify()
	return true
}

func (o *clientOwner) expireMatches(now time.Time) {
	if o.results == nil {
		return
	}
	for h, v := range o.results.waiting {
		if v.pair != h.pair || h.pair.check(o, now) != nil {
			h.report.canceled = true
			o.abandon(h)
		} else if !now.Before(v.until) {
			h.report.expired = true
			o.abandon(h)
		}
	}
}

// Synchronous reads cannot return stale availability just because a
// timer has not run. Preserve settlement after loss of the channel.
func (o *clientOwner) status(h *registrationHandle) (handleState, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	var s handleState
	if !o.tracks(h) || !h.report.published {
		return s, errAssociation
	}
	if now, err := o.current(); err == nil {
		o.expireMatches(now)
		t := o.live[h.create]
		if t != nil && t.handle == h && !o.lostRoute(t, now) {
			if err := t.change.check(now); err != nil {
				o.finish(t, now, errUncertain, true)
			} else if !t.change.closing {
				s.lease = t.change.reg.lease
			}
		}
	}
	_, s.available = o.results.waiting[h]
	s.canceled, s.expired = h.report.canceled, h.report.expired
	s.changed, s.end = h.report.changed, h.report.end
	return s, nil
}

// Serialized with local cancellation and revocation. A caller which
// wins take owns the original punch budget, never a fresh one.
func (o *clientOwner) take(
	ctx context.Context, h *registrationHandle,
) (localMatch, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if h != nil && h.peerOrder != (invitation.Attempt{}) {
		return localMatch{}, errAssociation
	}
	return o.takeLocked(ctx, h)
}

func (o *clientOwner) takeLocked(
	ctx context.Context, h *registrationHandle,
) (localMatch, error) {
	c := o.c
	var zero localMatch
	if !o.tracks(h) || !h.report.published || h.pair != nil {
		return zero, errAssociation
	}
	if err := o.check(); err != nil {
		return zero, err
	}
	v, ok := o.results.waiting[h]
	if !ok || v.pair != nil {
		return zero, errAssociation
	}
	if o.draining || !o.matches(h, v) {
		o.abandon(h)
		return zero, errAssociation
	}
	now, err := o.authorize(c.clock.Now(), c.active)
	if err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		h.report.canceled = true
		o.abandon(h)
		return zero, err
	}
	o.abandon(h)
	if now.Before(v.delivery.accepted) || !now.Before(v.until) {
		return zero, errExpired
	}
	return v, nil
}

func (o *clientOwner) matches(h *registrationHandle, v localMatch) bool {
	op := v.response
	self := readAddress(o.c.observed[:])
	return v.channel == o.c.id && v.route == o.route && op.kind == opMatched &&
		op.create == h.create && op.role == o.role && self == op.self &&
		o.policy.permits(self, op.peer)
}
