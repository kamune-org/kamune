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
type v3Results struct {
	v3Redacted
	waiting  map[*v3Handle]v3LocalMatch
	alarm    chan struct{}
	ended    chan struct{}
	launches int
}

func newResultsV3() *v3Results {
	return &v3Results{
		waiting: make(map[*v3Handle]v3LocalMatch),
		alarm:   make(chan struct{}, 1), ended: make(chan struct{}),
	}
}

// End pending admission at the start of orderly shutdown or at
// channel retirement, whichever happens first. The broker remains
// usable only to settle outstanding requests.
func (o *v3ClientOwner) stopAdmission() {
	if !o.draining && o.results != nil {
		close(o.results.ended)
	}
	o.draining = true
}

type v3Report struct {
	v3Redacted
	book                         *v3Results
	self                         *v3Handle
	changed                      chan struct{}
	end                          v3Terminal
	published, canceled, expired bool
}

// Settlement is separate from both local cancellation and possession
// of a match. A refusal to withdraw cannot confirm remote cancellation.
type v3Terminal struct {
	v3Redacted
	cause                     error
	request, response, reason byte
	complete                  bool
}

type v3HandleState struct {
	v3Redacted
	changed                      <-chan struct{}
	lease                        time.Time
	end                          v3Terminal
	canceled, available, expired bool
}

// A first timely match has its own deadline. No token, link, RID or
// mutable eligibility lookup belongs in the captured constraints.
type v3LocalMatch struct {
	v3Redacted
	pair     *v3RouteGuard
	delivery v3Delivery
	until    time.Time
	route    v3Route
	response v3Operation
	channel  v3ID
	use      byte
}

func (o *v3ClientOwner) full() bool {
	n := len(o.live)
	if o.results != nil {
		o.expireMatches(o.c.clock.Now())
		n += len(o.results.waiting) + o.results.launches
	}
	return n >= v3HandleLimit
}

func (o *v3ClientOwner) tracks(h *v3Handle) bool {
	return o.results != nil && h != nil && h.report != nil &&
		h.report.book == o.results && h.report.self == h
}

// Return a new generation for each status change. Closing wakes every
// waiter without retaining events or requiring a consuming reader.
func (h *v3Handle) notify() {
	if r := h.report; r != nil {
		close(r.changed)
		r.changed = make(chan struct{})
	}
}

func (h *v3Handle) answer(op v3Operation) {
	if r := h.report; r != nil {
		r.end.response, r.end.reason = op.kind, op.reason
	}
}

func (t *v3Task) settle(cause error) {
	h := t.handle
	if r := h.report; r != nil {
		if t.change.closing && r.end.response != v3Withdrawn &&
			!errors.Is(cause, errV3Uncertain) {
			cause = errors.Join(errV3Uncertain, cause)
		}
		r.end.complete, r.end.cause = true, cause
		r.end.request = t.change.reg.assoc.current.kind
		if r.end.response == v3Matched {
			r.end.request = v3Register
		}
		h.notify()
	}
	h.finish(cause)
	h.settled <- cause
}

func (o *v3ClientOwner) retain(t *v3Task, op v3Operation, d v3Delivery) {
	h := t.handle
	if !o.tracks(h) {
		return
	}
	end := d.accepted.Add(10 * time.Second)
	if !d.discovery.IsZero() && d.discovery.Before(end) {
		end = d.discovery
	}
	o.results.waiting[h] = v3LocalMatch{
		pair:     h.pair,
		delivery: d, response: op, until: end, route: o.route, channel: o.c.id,
		use: t.change.reg.assoc.register.use,
	}
	h.answer(op)
}

func (o *v3ClientOwner) abandon(h *v3Handle) bool {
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

func (o *v3ClientOwner) expireMatches(now time.Time) {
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
func (o *v3ClientOwner) status(h *v3Handle) (v3HandleState, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	var s v3HandleState
	if !o.tracks(h) || !h.report.published {
		return s, errV3Association
	}
	if now, err := o.current(); err == nil {
		o.expireMatches(now)
		t := o.live[h.create]
		if t != nil && t.handle == h && !o.lostRoute(t, now) {
			if err := t.change.check(now); err != nil {
				o.finish(t, now, errV3Uncertain, true)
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
func (o *v3ClientOwner) take(
	ctx context.Context, h *v3Handle,
) (v3LocalMatch, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if h != nil && h.peerOrder != (invitation.Attempt{}) {
		return v3LocalMatch{}, errV3Association
	}
	return o.takeLocked(ctx, h)
}

func (o *v3ClientOwner) takeLocked(
	ctx context.Context, h *v3Handle,
) (v3LocalMatch, error) {
	c := o.c
	var zero v3LocalMatch
	if !o.tracks(h) || !h.report.published || h.pair != nil {
		return zero, errV3Association
	}
	if err := o.check(); err != nil {
		return zero, err
	}
	v, ok := o.results.waiting[h]
	if !ok || v.pair != nil {
		return zero, errV3Association
	}
	if o.draining || !o.matches(h, v) {
		o.abandon(h)
		return zero, errV3Association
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
		return zero, errV3Expired
	}
	return v, nil
}

func (o *v3ClientOwner) matches(h *v3Handle, v v3LocalMatch) bool {
	op := v.response
	self := readAddressV3(o.c.observed[:])
	return v.channel == o.c.id && v.route == o.route && op.kind == v3Matched &&
		op.create == h.create && op.role == o.role && self == op.self &&
		o.policy.permits(self, op.peer)
}
