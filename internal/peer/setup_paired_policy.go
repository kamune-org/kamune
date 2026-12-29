package peer

import (
	"context"
	"math"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Called under the book lock. The validated pin and the relationship
// must remain eligible together. No enrollment or revision adoption.
func (x *setup) checkPaired(ctx context.Context) error {
	p := x.paired
	err := x.owner.read(x.pin, func(l *peerstate.Ledger) error {
		if !p.permits(l.Peers[x.pin.Identity]) {
			return ErrPairStale
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := x.live(); err != nil {
		return err
	}
	return peerpin.CheckContext(ctx)
}

// A successful durable mismatch invalidates its own route epoch. Only
// this listener can still send Stop, under the exact new suspension
// and the unchanged pin. Never use this exception to attach or recover.
func (x *setup) checkRefusal(ctx context.Context) error {
	p := x.paired
	if p.reconnect == nil && p.current() {
		return ErrPairStale
	}
	return x.suspendedRefusal(ctx, p.before, p.refusal)
}

func (x *setup) suspendedRefusal(
	ctx context.Context, before peerstate.PairRevision, refusal uint64,
) error {
	o := x.owner
	if _, ok := o.pending[x]; !ok || x.side != listener || !x.resolved ||
		x.slot == nil || x.start.book != o.book || x.reserved ||
		x.plan.ApprovedRecovery || x.plan.Result != peerstate.Outcome(stop) ||
		o.book.revision == math.MaxUint64 || refusal == 0 ||
		o.book.slot(x.pin.Identity).changed != refusal {
		return ErrPairStale
	}
	// A service epoch notification may be delayed. For rediscovery
	// the owner change above and the durable suspension below must
	// both belong to this exact listener's comparison.
	after := before
	after.Authority++
	if x.plan.Before != after || x.plan.Received == after.Generation {
		return ErrPairStale
	}
	err := o.read(x.pin, func(l *peerstate.Ledger) error {
		r := l.Peers[x.pin.Identity]
		if r == nil || !r.Suspended || r.PairRevision != after {
			return ErrPairStale
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := x.localPolicy(); err != nil {
		return err
	}
	return peerpin.CheckContext(ctx)
}

// A paired reconnect can only recheck an existing pin. Consult the
// same store and setup at every verifier, disclosure and Confirm gate.
// A caller cannot supply an alternative pin owner, key or start ticket.
type reconnectPins struct{ x *setup }

func (p reconnectPins) Snapshot(ctx context.Context) (peerpin.Revision, error) {
	x := p.x
	x.owner.book.mu.Lock()
	defer x.owner.book.mu.Unlock()
	var err error
	if x.paired.refusal != 0 {
		err = x.checkRefusal(ctx)
	} else {
		err = x.checkPaired(ctx)
	}
	if err != nil {
		return peerpin.Revision{}, err
	}
	return x.pin, nil
}

func (p reconnectPins) Commit(
	ctx context.Context, pin peerpin.Revision, candidate attest.PublicIdentity,
) (peerpin.Revision, error) {
	x := p.x
	x.owner.book.mu.Lock()
	defer x.owner.book.mu.Unlock()
	if pin != x.pin || pin.Number == 0 || pin.Identity != candidate {
		return peerpin.Revision{}, ErrPinChanged
	}
	if err := x.checkPaired(ctx); err != nil {
		return peerpin.Revision{}, err
	}
	return pin, nil
}

// The service adapter checks the exact path ticket before transfer.
// Require its full association on broker paths. Intersect additional
// expectations with the original pin even on a relay.
func (x *setup) reconnectPolicy(route path, verify verifier) (policy, error) {
	r := x.paired.reconnect
	var s retrySelection
	if r.shared != nil {
		s = r.shared.choice
	} else {
		s = r.search.selection
	}
	if verify == nil {
		return policy{}, ErrVerification
	}
	if route.broker != (s.service == viaBroker) {
		return policy{}, ErrAssociation
	}
	route = route.withPeers(s.pin.Identity)
	key := x.owner.book.key
	if err := route.check(x.side, key.Identity(), s.pin.Identity); err != nil {
		return policy{}, err
	}
	if m := route.match; m != nil {
		id, err := s.deployment.BrokerServiceID()
		origin := m.origin.pair
		if err != nil || origin.before != s.before || origin.service != id ||
			origin.contact != s.pin.Contact || origin.pin != s.pin.Number {
			return policy{}, ErrAssociation
		}
	}
	return policy{
		pins: reconnectPins{x}, key: key, pair: x.start, path: route,
		verify: verify,
	}, nil
}
