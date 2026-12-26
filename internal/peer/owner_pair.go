package peer

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func (l *localLink) live() bool {
	if l.record == nil {
		return false
	}
	select {
	case <-l.record.done:
		return false
	default:
		return true
	}
}

func (a *attachment) remoteGeneration() generation {
	if a.side == listener {
		return a.req.generation
	}
	return a.result.generation
}

// The pairing coordinator holds both book.mu and this connection's
// mutex. Never reacquire either from these callbacks.
func (o *localOwner) status(a attachment) (pairStatus, error) {
	if o.drained != nil {
		return pairStatus{}, ErrShutdown
	}
	link := o.links[a.id]
	if link == nil || link.intent != a {
		return pairStatus{}, ErrPairStale
	}
	var status pairStatus
	err := o.read(a.pin, func(l *peerstate.Ledger) error {
		r := l.Peers[a.pin.Identity]
		s := l.Sessions[peerstate.ID(a.id)]
		if r == nil || s == nil || r.PairRevision != link.revision ||
			s.Invalidated || s.Pair() != r.PairID {
			return ErrPairStale
		}
		live := link.live()
		if live && !s.Owns(link.handle) {
			return ErrPairStale
		}
		status = pairStatus{
			generation: generation(r.Generation), suspended: r.Blocked(),
			restricted: a.result.outcome == recovery, live: live,
			eligible: live && s.Generation == (peerstate.Generation{}),
		}
		return nil
	})
	return status, err
}

// Consult existing fields only. An aborted attempt never contributes
// a new record, digest or secret to this check.
func (o *localOwner) checkGeneration(pin peerpin.Revision, g generation) error {
	for _, link := range o.links {
		a := link.intent
		if link.live() && a.pin.Identity == pin.Identity &&
			(a.req.generation == g || a.result.generation == g) {
			return peerstate.ErrGeneration
		}
	}
	for x := range o.pending {
		if x.pin.Identity == pin.Identity && x.received == g {
			return peerstate.ErrGeneration
		}
	}
	return o.read(pin, func(l *peerstate.Ledger) error {
		p := revision(l, pin.Identity)
		return l.CheckGeneration(p.PairID, peerstate.Generation(g),
			peerstate.Generation{})
	})
}

func (o *localOwner) publish(c pairPublication, borrow rootBorrow) error {
	a := c.attachment
	link := o.links[a.id]
	slot := o.book.slot(a.pin.Identity)
	p := slot.selected
	if p == nil || p.link.bound != a || !p.mutual() || p.ended ||
		!p.link.current() || p.binding.generation != c.generation ||
		link == nil || link.intent != a || c.associate != link.live() ||
		c.associate != (borrow != nil) {
		return ErrPairStale
	}
	if err := o.checkGeneration(a.pin, c.generation); err != nil {
		return err
	}
	confirmed := peerstate.Confirmation{
		Before: link.revision, Remote: peerstate.Generation(a.remoteGeneration()),
		Selected: link.handle, Next: peerstate.Generation(c.generation),
		Secret: c.root, Retired: !link.live(),
	}
	err := o.decide(a.pin, func(d *peerstate.Decision) error {
		if !time.Now().Before(p.deadline) {
			return context.DeadlineExceeded
		}
		_, err := d.Confirm(confirmed, peerstate.Lend(borrow))
		return err
	})
	if err == nil {
		// p.end advances the pairing work revision on return. Unrelated
		// live conversations retain only their existing chat rights.
		o.cancelPeer(a.pin.Identity, nil)
	}
	return err
}
