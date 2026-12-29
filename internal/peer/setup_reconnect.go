package peer

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// A single-ID dial or pool leg carries the current attempt ticket.
// A shared listener starts without a search or ID. Only a verified
// request may supply its exact matching window.
type reconnectSetup struct {
	driver    *setup
	attempt   <-chan struct{}
	bound     chan *listenerWait
	shared    *selectedListener
	search    *ownedSearch
	ticket    *retryTicket
	window    *listenerWait
	claimed   atomic.Bool
	committed bool
	cause     attemptResult // final result for a serial discovery listener
}

func (p *reconnectSetup) live(now time.Time) error {
	q := p.search
	if p.shared != nil {
		if !p.shared.active() {
			return ErrRouting
		}
		if p.window == nil {
			return nil
		}
		select {
		case <-p.window.done:
			return peerstate.ErrOwner
		default:
		}
	} else if q == nil || !q.clock.current(p.ticket) {
		return ErrRouting
	}
	return q.signalsAt(now)
}

// Check the exact selected pin and role before installing any
// reservation. Discovery budgets must not become handshake parents.
func (x *setup) bindReconnect(
	s retrySelection, p *reconnectSetup, end time.Time, caller <-chan struct{},
) error {
	o := x.owner
	if x.pin != s.pin || s.owner != o.routeStop || !s.enabled(x.side) ||
		end.IsZero() || caller == nil {
		return ErrRouting
	}
	disabled := s.dial
	if x.side == listener {
		disabled = s.listen
	}
	p.driver = x
	x.paired = &pairedSetup{
		before: s.before, owner: s.owner, epoch: s.epoch, disabled: disabled,
		caller: caller, end: end, reconnect: p,
	}
	x.plan.Before = s.before
	return x.live()
}

// No service work can start until the claim and the outgoing
// reservation have succeeded under the same owner lock. The listener
// never reserves merely because a routing slot is tied to one ID.
func (q *ownedSearch) prepare(
	ctx context.Context, t *retryTicket, s retrySelection,
) (*setup, time.Time, retryDecision, error) {
	o, r := q.owner, q.clock
	o.book.mu.Lock()
	if !r.current(t) || r.stage != queuedAttempt {
		o.book.mu.Unlock()
		return nil, time.Time{}, retryDecision{}, nil
	}
	side := r.side
	o.book.mu.Unlock()
	end, ok := ctx.Deadline()
	if !ok {
		return nil, time.Time{}, q.stopQueued(t), ErrState
	}
	x, err := o.beginFor(ctx, side, "", q.loss.prior.DenyFallback, s.pins)
	if err != nil {
		return nil, time.Time{}, q.stopQueued(t), err
	}
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	cutoff, d, err := q.claimLocked(t, s)
	if err != nil || cutoff.IsZero() {
		x.cancel()
		x.release(false)
		return nil, time.Time{}, d, err
	}
	p := &reconnectSetup{search: q, ticket: t, attempt: ctx.Done()}
	if !q.until.IsZero() && q.until.Before(end) {
		end = q.until
	}
	err = x.bindReconnect(s, p, end, q.caller)
	if err == nil && side == listener && r.phase != poolPhase {
		err = ErrRouting
	}
	if err != nil {
		x.cancel()
		x.release(false)
		return nil, time.Time{}, r.end(retryStop), err
	}
	if side == dialer {
		x.plan.Prior = q.loss.prior
		o.held[sessionID(x.plan.Requested)] = x
	}
	q.prepared = x
	if end.Before(cutoff) {
		cutoff = end
	}
	return x, cutoff, d, nil
}

func (q *ownedSearch) stopQueued(t *retryTicket) retryDecision {
	q.owner.book.mu.Lock()
	defer q.owner.book.mu.Unlock()
	if q.clock.current(t) && q.clock.stage == queuedAttempt {
		return q.clock.end(retryStop)
	}
	return retryDecision{}
}

func (l *selectedListener) prepare(
	ctx context.Context, deny bool,
) (*setup, error) {
	end, ok := ctx.Deadline()
	if !ok || !l.active() {
		return nil, ErrRouting
	}
	o := l.owner
	x, err := o.beginFor(ctx, listener, "", deny, l.choice.pins)
	if err != nil {
		return nil, err
	}
	caller := ctx.Done()
	o.book.mu.Lock()
	p := &reconnectSetup{shared: l, bound: make(chan *listenerWait, 1)}
	err = x.bindReconnect(l.choice, p, end, caller)
	if err == nil {
		err = o.read(x.pin, func(ledger *peerstate.Ledger) error {
			if !x.paired.permits(ledger.Peers[x.pin.Identity]) {
				return ErrPairStale
			}
			return x.live()
		})
	}
	o.book.mu.Unlock()
	if err != nil {
		return nil, errors.Join(err, x.abandon())
	}
	return x, nil
}

// An explicitly paired path never authorizes recovery. The full
// independent pin, generation and session checks still apply.
func (p *pairedSetup) permitsPrior(x *setup) bool {
	if d := p.direct; d != nil {
		return d.driver == x && p.reconnect == nil &&
			x.plan.Requested != "" && x.plan.Before == p.before &&
			x.pin.Identity == p.before.Remote
	}
	r := p.reconnect
	if r == nil || r.search == nil {
		return false
	}
	q := r.search
	before := q.loss.prior
	prior := x.plan.Prior
	if before.DenyFallback && !prior.DenyFallback {
		return false
	}
	before.DenyFallback = prior.DenyFallback
	if prior != before || p.before != before.Before || x.owner != q.owner {
		return false
	}
	if r.shared != nil {
		return x.side == listener && r.window != nil && r.window == q.wait &&
			r.shared == q.selection.shared
	}
	return q.clock.current(r.ticket) && q.clock.stage == handedToPeer &&
		q.clock.side == x.side
}

func (p *pairedSetup) permitsNew() bool {
	r := p.reconnect
	return r == nil || r.shared != nil && r.shared.standing &&
		r.search == nil && r.window == nil
}
