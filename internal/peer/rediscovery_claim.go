package peer

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// Apply the fresh eligibility decision after the store returns. The
// original window includes time spent waiting for storage. Never turn
// a continuation-only request into a replacement or revive a pool.
func (q *ownedSearch) queued(
	action retryAction, p retryPlan, busy bool,
) (retryDecision, error) {
	r := q.clock
	if !r.sample(q.transitionTime()) ||
		r.plan.mode == peerstate.ContinueOnly && p.mode != r.plan.mode ||
		r.plan.mode == peerstate.Fallback && p.mode != r.plan.mode {
		return r.end(retryStop), peerstate.ErrEligibility
	}
	if err := q.policyAt(r.last); err != nil {
		return r.end(retryStop), err
	}
	if !q.selection.enabled(r.side) {
		return r.end(retryStop), ErrRouting
	}
	r.plan.mode = p.mode
	if r.plan.stable != p.stable {
		r.plan.stable = 0
	}
	if busy && r.ready.IsZero() {
		r.backoff()
		action = retryBusy
	}
	if q.sharing() {
		return q.delegate()
	}
	if !r.last.Before(r.phaseEnd) || r.phase == poolPhase &&
		(!p.hasPool || p.mode == peerstate.Fallback) {
		d := r.stable()
		if d.action == retryStop {
			return d, ErrRouting
		}
		if q.sharing() {
			return q.delegate()
		}
		return d, nil
	}
	return r.decision(action), nil
}

// Claim only one action for the original selection. A nonzero deadline
// permits starting service setup, never releasing a routing credential
// or starting a peer handshake. Those need their own live checks.
func (q *ownedSearch) claim(
	t *retryTicket, selected retrySelection,
) (time.Time, retryDecision, error) {
	q.owner.book.mu.Lock()
	defer q.owner.book.mu.Unlock()
	return q.claimLocked(t, selected)
}

func (q *ownedSearch) claimLocked(
	t *retryTicket, selected retrySelection,
) (time.Time, retryDecision, error) {
	r := q.clock
	if !r.current(t) || r.stage != queuedAttempt {
		return time.Time{}, retryDecision{}, nil
	}
	if selected != q.selection {
		return time.Time{}, r.end(retryStop), ErrRouting
	}
	p, busy, err := q.inspect()
	if err != nil {
		return time.Time{}, r.end(retryStop), err
	}
	d, err := q.queued(retryNone, p, false)
	if err != nil || d.action != retryNone {
		return time.Time{}, d, err
	}
	end, d := r.start(t, r.last)
	if !q.until.IsZero() && q.until.Before(end) {
		end = q.until
	}
	if busy && !end.IsZero() {
		return time.Time{}, r.finish(t, searchBusy, r.last), nil
	}
	return end, d, nil
}

// After teardown re-evaluate the need to reconnect before returning
// any new work. Neither a delayed cancellation nor a storage failure
// can roll back a completed local attachment.
func (q *ownedSearch) report(
	t *retryTicket, result attemptResult,
) (retryDecision, error) {
	return q.reportFor(nil, t, result)
}

// Only the setup holding the claim may complete it, after releasing
// its reservation and closing its old leg. A delayed service callback
// cannot advance a search while the peer driver is still running.
func (q *ownedSearch) reportFor(
	x *setup, t *retryTicket, result attemptResult,
) (retryDecision, error) {
	o, r := q.owner, q.clock
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if q.prepared != x {
		return retryDecision{}, nil
	}
	q.prepared = nil
	if !r.current(t) {
		if x != nil && r.stage == searchEnded {
			return retryDecision{action: retryStop}, nil
		}
		return retryDecision{}, nil
	}
	// The old direction and the phase switch share one decision instant.
	now := q.transitionTime()
	if result != searchCommitted && result != searchTerminal {
		// Cleanup cancels the driver's child. A separate attempt
		// parent may also have ended while Close was blocking.
		if x != nil {
			if !now.Before(x.paired.end) {
				return r.end(retryStop), context.DeadlineExceeded
			}
			select {
			case <-x.paired.reconnect.attempt:
				return r.end(retryStop), context.Canceled
			default:
			}
		}
		if err := q.policyAt(now); err != nil {
			return r.end(retryStop), err
		}
		if !q.selection.enabled(r.side) {
			return r.end(retryStop), ErrRouting
		}
	}
	d := r.finish(t, result, now)
	if d.ticket == nil {
		return d, nil
	}
	p, busy, err := q.inspect()
	if err != nil {
		return r.end(retryStop), err
	}
	return q.queued(d.action, p, busy)
}
