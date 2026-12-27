package peer

import (
	"context"
	"errors"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Only an actual carrier failure that wins retirement can supply the
// retry classification. No late write may relabel a protocol failure,
// shutdown, explicit interruption or peer close.
func (r records) wireFailureLocked(err error) func() {
	if r.out != nil {
		r.transportLost = transportError(err) && !errors.Is(err, ErrIdle) &&
			!errors.Is(err, context.DeadlineExceeded)
	}
	return r.retireLocked(interrupted)
}

// Read only after retirement publishes the cause. An early attempt
// cannot consume a subsequent loss of this same connection.
func (r records) dropCause() (attemptResult, error) {
	if r.recordState == nil {
		return 0, peerstate.ErrOwner
	}
	select {
	case <-r.done:
		if r.transportLost {
			return searchTransport, nil
		}
		return searchTerminal, nil
	default:
		return 0, peerstate.ErrBusy
	}
}

// One local interruption, consumable once under book.mu. Never retain
// records, a carrier, exporter, root or credential. A reopened owner
// has no evidence that a discovery budget is unused.
type droppedChat struct {
	routingSecret
	done  <-chan struct{}
	pin   peerpin.Revision
	prior peerstate.Prior
	last  role
}

// Called inside the exact End transaction after successful detach.
// The original attachment may have gained its first generation later.
// Read the resulting ledger instead of the old link revision.
func interruptedChat(l *peerstate.Ledger, link *localLink) *droppedChat {
	a := link.intent
	p := l.Peers[a.pin.Identity]
	s := l.Sessions[peerstate.ID(a.id)]
	if p == nil || s == nil || s.State != peerstate.Detached ||
		s.Invalidated || s.ReplacedBy != "" || s.Pair() != p.PairID ||
		s.Generation != p.Generation || !p.Automatic(p.PairRevision) {
		return nil
	}
	return &droppedChat{
		done: link.record.done, pin: a.pin, last: a.side,
		prior: peerstate.Prior{
			Requested: s.ID, Before: p.PairRevision,
			Owner: s.Owner, DenyFallback: s.DenyFallback,
		},
	}
}

// Retirement closes done before owner cleanup. Wait for publication
// without holding any lock, even if the carrier's Close then blocks.
// An active chat cannot be interrupted to manufacture a loss.
func (r records) waitForEnd(ctx context.Context, s retrySelection) error {
	if r.recordState == nil || r.settled == nil {
		return peerstate.ErrOwner
	}
	select {
	case <-r.done:
	default:
		return peerstate.ErrBusy
	}
	// A published result belongs to the owner. Preserve its one-shot
	// loss consumption and terminal diagnosis even on concurrent loss.
	select {
	case <-r.settled:
		return peerpin.CheckContext(ctx)
	default:
	}
	// A selected driver can be joined by owner shutdown even before
	// publication. Do not let a delayed or foreign retirement hold it.
	// When two directions exist only the search can choose between them.
	var disabled <-chan struct{}
	if s.listen == nil {
		disabled = s.dial
	} else if s.dial == nil {
		disabled = s.listen
	}
	select {
	case <-r.settled:
		return peerpin.CheckContext(ctx)
	case <-ctx.Done():
		return ctx.Err()
	case <-s.owner:
		return ErrOwnerUnavailable
	case <-s.epoch:
		return peerstate.ErrStale
	case <-disabled:
		return ErrRouting
	}
}

// Never let a stale handle consume a later interruption of the same ID.
// The witness proves neither a retryable cause nor current eligibility.
func (o *localOwner) takeDrop(id sessionID, r records) (*droppedChat, error) {
	if o.drained != nil {
		return nil, ErrShutdown
	}
	if err := o.available(); err != nil {
		return nil, err
	}
	d := o.drops[id]
	if d == nil || r.recordState == nil || d.done != r.done {
		return nil, peerstate.ErrOwner
	}
	delete(o.drops, id)
	return d, nil
}
