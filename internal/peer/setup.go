package peer

import (
	"context"
	"crypto/sha512"
	"errors"
	"math"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// One setup belongs to one serial handshake driver. The coordinator
// tracks it before any dial or listener wait. All mutable fields are
// protected by the book, including while invalidating other setups.
type setup struct {
	ctx                       context.Context
	pins                      peerpin.Owner
	cancel                    context.CancelFunc
	owner                     *localOwner
	paired                    *pairedSetup
	explicit                  *explicitCheck
	start                     *pairStart
	slot                      *slot
	check                     peerstate.Check
	pin                       peerpin.Revision
	candidate                 attest.PublicIdentity
	plan                      peerstate.Attachment
	received                  generation
	final                     [sha512.Size]byte
	side                      role
	armed, resolved, reserved bool
	selectedDirect            bool // exact New or prior ID
}

func (o *localOwner) beginFor(
	ctx context.Context, side role, prior sessionID, deny bool, pins peerpin.Owner,
) (*setup, error) {
	if pins == nil {
		pins = o.pins
	}
	if localRole(side) == 0 || prior != "" && (side != dialer || !prior.valid()) {
		return nil, ErrState
	}
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	start, err := o.book.startLocked()
	if err != nil {
		return nil, err
	}
	pin, err := pins.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if o.drained != nil {
		return nil, ErrShutdown
	}
	if err := o.available(); err != nil {
		return nil, err
	}
	if pin.Scope != o.book.scope || !pin.ValidFor(o.book.key) {
		return nil, ErrPinChanged
	}
	child, cancel := context.WithCancel(ctx)
	x := &setup{
		ctx: child, cancel: cancel, owner: o, start: start,
		pin: pin, pins: pins, side: side,
	}
	x.plan.Role = localRole(side)
	x.plan.DenyFallback = deny
	o.pending[x] = struct{}{}
	err = x.live()
	if err == nil && prior != "" {
		err = x.reserveOutgoing(prior)
	}
	if err != nil {
		cancel()
		x.release(false)
		return nil, err
	}
	return x, nil
}

// Register before any driver work, including the listener's first
// read. Idle, unclaimed listener tickets do not hold shutdown open.
func (x *setup) enter() error {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if o.drained != nil {
		return ErrShutdown
	}
	if err := x.live(); err != nil {
		return err
	}
	o.drivers.Add(1)
	return nil
}

// current deliberately ignores cancellation when resolving a verified
// generation. No cancelled setup may use this alone to grant rights.
func (x *setup) current() error {
	o := x.owner
	if err := o.available(); err != nil {
		return err
	}
	if _, ok := o.pending[x]; !ok || x.start.book != o.book ||
		o.book.revision == math.MaxUint64 {
		return ErrPairStale
	}
	if x.paired != nil && !x.paired.current() {
		return ErrPairStale
	}
	if id := x.pin.Identity; id != (attest.PublicIdentity{}) {
		s := o.book.slot(id)
		s.reap()
		if x.start.revision < s.changed || o.book.revision == math.MaxUint64 {
			return ErrPairStale
		}
	}
	return nil
}

func (x *setup) live() error {
	if err := x.current(); err != nil {
		return err
	}
	return x.localPolicy()
}

func (x *setup) localPolicy() error {
	if x.paired != nil {
		if err := x.paired.policy(); err != nil {
			return err
		}
	}
	if err := peerpin.CheckContext(x.ctx); err != nil {
		return err
	}
	if x.slot != nil {
		return x.slot.live(finishing)
	}
	return nil
}

func (o *localOwner) cancelPeer(id attest.PublicIdentity, except *setup) {
	if slot := o.book.peers[id]; slot != nil && slot.listeners != nil {
		close(slot.listeners)
		slot.listeners = nil
	}
	if o.listeners != nil {
		o.listeners.invalidate(id, false)
	}
	for key, d := range o.drops {
		if d.pin.Identity == id {
			delete(o.drops, key)
		}
	}
	for x := range o.pending {
		if x != except && x.pin.Identity == id {
			x.cancel()
		}
	}
}

func (x *setup) prior(id sessionID) error {
	if !id.valid() || x.pin.Number == 0 {
		return peerstate.ErrOwner
	}
	o := x.owner
	return o.read(x.pin, func(l *peerstate.Ledger) error {
		s := l.Sessions[peerstate.ID(id)]
		if s == nil || s.Remote != x.pin.Identity {
			return peerstate.ErrOwner
		}
		x.plan.Before = revision(l, x.pin.Identity)
		x.plan.Requested = s.ID
		x.plan.Owner = s.Owner
		return nil
	})
}

// Check the earlier marker for A before returning a generic busy
// result. A later attachment of B cannot extend A's busy exception.
func (x *setup) checkPrior(d *peerstate.Decision, err error) error {
	o := x.owner
	id := sessionID(x.plan.Requested)
	if errors.Is(err, peerstate.ErrReplaced) {
		return d.Retry(x.plan.Prior, o.replaced[id])
	}
	if err == nil && o.held[id] != nil && o.held[id] != x {
		return peerstate.ErrBusy
	}
	return err
}

// The dialer reserves before opening a path. Recheck and select the
// actual request after verification, before any disclosure.
func (x *setup) reserveOutgoing(id sessionID) error {
	if err := x.prior(id); err != nil {
		return err
	}
	o := x.owner
	err := o.decide(x.pin, func(d *peerstate.Decision) error {
		if err := x.live(); err != nil {
			return err
		}
		_, err := d.Request(x.plan.Prior)
		return x.checkPrior(d, err)
	})
	if err == nil {
		o.held[id] = x
	}
	return err
}

// Include ephemeral destinations of unrelated pending handshakes in
// the budget. Already persisted fallback destinations count only once.
func (x *setup) reserveFresh(id sessionID) error {
	o := x.owner
	if !id.valid() {
		return ErrState
	}
	if o.held[id] != nil {
		return peerstate.ErrBusy
	}
	return o.read(x.pin, func(l *peerstate.Ledger) error {
		used := l.Occupied()
		if _, found := used[peerstate.ID(id)]; found {
			return peerstate.ErrBusy
		}
		for pending := range o.held {
			used[peerstate.ID(pending)] = struct{}{}
		}
		if len(used) >= peerstate.SessionLimit {
			return peerstate.ErrCapacity
		}
		return nil
	})
}

func (x *setup) release(success bool) {
	o := x.owner
	delete(o.pending, x)
	for id, holder := range o.held {
		if holder == x {
			delete(o.held, id)
		}
	}
	if !success {
		x.plan.Pending.Release()
		prior := sessionID(x.plan.Requested)
		if o.replaced[prior] == x.plan.Pending {
			delete(o.replaced, prior)
		}
	}
}

// Clear only this driver's marker. A failed write fences the owner
// before any alias can retry cancellation. Do not wait for wire close.
func (x *setup) abandon() error {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	x.cancel()
	if _, ok := o.pending[x]; !ok {
		return nil
	}
	defer x.release(false)
	if x.check == (peerstate.Check{}) {
		return nil
	}
	return o.edit(x.pin, func(l *peerstate.Ledger) error {
		r := l.Peers[x.pin.Identity]
		if r == nil {
			return peerstate.ErrStale
		}
		err := r.Cancel(x.check)
		if errors.Is(err, peerstate.ErrStale) && r.Number != x.plan.Before.Number {
			return nil
		}
		return err
	})
}
