package peer

import (
	"context"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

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
func (r records) waitForEnd(ctx context.Context) error {
	if r.recordState == nil || r.settled == nil {
		return peerstate.ErrOwner
	}
	select {
	case <-r.done:
	default:
		return peerstate.ErrBusy
	}
	select {
	case <-r.settled:
		return peerpin.CheckContext(ctx)
	case <-ctx.Done():
		return ctx.Err()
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
