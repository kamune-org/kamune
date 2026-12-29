package peer

import (
	"context"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Snapshot of one explicitly selected installation and contact. Only
// its authenticated service adapter supplies these immutable signals.
// A nil direction was never enabled. A closed signal is irreversible.
// These checks cannot validate a service proof or release a credential.
type retrySelection struct {
	routingSecret
	pins                       peerpin.Owner
	shared                     *selectedListener
	owner, epoch, dial, listen <-chan struct{}
	deployment                 attest.PublicIdentity
	pin                        peerpin.Revision
	before                     peerstate.PairRevision
	service                    retryService
}

func (s *retrySelection) enabled(side role) bool {
	ch := s.dial
	if side == listener {
		ch = s.listen
	}
	if ch == nil || side != dialer && side != listener {
		return false
	}
	select {
	case <-ch:
		return false
	default:
		return true
	}
}

// The outer owner serializes the clock and all grants. Keep the prior
// ID, ownership evidence and fallback preference on the peer side.
type ownedSearch struct {
	routingSecret
	prepared  *setup
	wait      *listenerWait
	boundary  listenerStamp
	owner     *localOwner
	loss      *droppedChat
	clock     *rediscovery
	caller    <-chan struct{}
	until     time.Time
	selection retrySelection
}

func (q *ownedSearch) policyAt(now time.Time) error {
	o, s := q.owner, &q.selection
	if o.drained != nil {
		return ErrShutdown
	}
	if err := o.available(); err != nil {
		return err
	}
	if s.shared != nil && (s.shared.owner != o || s.shared.choice != *s) {
		return ErrRouting
	}
	if s.owner == nil || s.owner != o.routeStop || s.epoch == nil ||
		s.pin != q.loss.pin || s.before != q.loss.prior.Before ||
		s.pin.Scope != o.book.scope || !s.pin.ValidFor(o.book.key) {
		return ErrRouting
	}
	return q.signalsAt(now)
}

// Safe under the shared table lock. No owner or key operation here.
func (q *ownedSearch) signalsAt(now time.Time) error {
	s := &q.selection
	if !q.until.IsZero() && !now.Before(q.until) {
		return context.DeadlineExceeded
	}
	select {
	case <-q.caller:
		return context.Canceled
	case <-s.owner:
		return ErrOwnerUnavailable
	case <-s.epoch:
		return peerstate.ErrStale
	default:
		return nil
	}
}

// No ID reservation and no root copy. Commit time maintenance even
// on refusal. An unrelated local reservation can be retried. A
// replacement's pending or first live owner never permits routing A.
func (q *ownedSearch) inspect() (retryPlan, bool, error) {
	if err := q.policyAt(q.owner.now()); err != nil {
		return retryPlan{}, false, err
	}
	o, s := q.owner, &q.selection
	prior := q.loss.prior
	p := retryPlan{history: freshSearch, service: s.service, last: q.loss.last}
	err := o.edit(s.pin, func(l *peerstate.Ledger) error {
		err := l.Decide(o.clock, o.now, func(d *peerstate.Decision) error {
			var err error
			p.mode, err = d.Request(prior)
			if errors.Is(err, peerstate.ErrReplaced) {
				return d.Retry(prior, o.replaced[sessionID(prior.Requested)])
			}
			return err
		})
		if err != nil {
			return err
		}
		entry := l.Sessions[prior.Requested]
		if entry == nil || entry.LastRole != localRole(p.last) {
			return peerstate.ErrOwner
		}
		p.hasPool = entry.Pool != (peerstate.Root{}) && s.enabled(p.last)
		return nil
	})
	if err != nil {
		return retryPlan{}, false, err
	}
	if err = q.policyAt(q.owner.now()); err != nil {
		return retryPlan{}, false, err
	}
	p.position, err = pairOrder(s.before.Local, s.before.Remote)
	if err != nil {
		return retryPlan{}, false, err
	}
	side := dialer
	if p.position == pairLo {
		side = listener
	}
	if s.enabled(side) {
		p.stable = side
	}
	busy := o.held[sessionID(prior.Requested)] != nil
	return p, busy, nil
}

// Only an explicitly classified transient transport loss can initiate
// automatic discovery. An interrupted record alone can also signify a
// terminal protocol failure. No restart constructs a fresh loss.
func (o *localOwner) rediscover(
	ctx context.Context, previous records, id sessionID, cause attemptResult,
	selected retrySelection, denyFallback bool,
) (*ownedSearch, retryDecision, error) {
	stop := retryDecision{action: retryStop}
	if err := previous.waitForEnd(ctx, selected); err != nil {
		return nil, stop, err
	}
	q := &ownedSearch{owner: o, selection: selected, caller: ctx.Done()}
	q.until, _ = ctx.Deadline()
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	loss, err := o.takeDrop(id, previous)
	if err != nil {
		return nil, stop, err
	}
	if cause != searchTransport {
		return nil, stop, ErrRouting
	}
	if _, err := selected.deployment.DeploymentFingerprint(); err != nil {
		return nil, stop, ErrRouting
	}
	q.loss = loss
	loss.prior.DenyFallback = loss.prior.DenyFallback || denyFallback
	start := q.transitionTime()
	p, busy, err := q.inspect()
	if err != nil {
		return nil, stop, err
	}
	var d retryDecision
	q.clock, d = beginSearch(p, start)
	if d.action == retryStop {
		return nil, d, ErrRouting
	}
	d, err = q.queued(d.action, p, busy)
	if err != nil {
		return nil, d, err
	}
	return q, d, nil
}
