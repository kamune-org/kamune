//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// A local choice for one verified contact and one selected service
// direction. A fresh channel needs fresh selection or an explicitly
// rebound choice. An old order is never valid on the new grant.
type V3TestBrokerRoute struct {
	routingSecret
	choice *brokerRouteChoice
}

type brokerRouteChoice struct {
	routingSecret
	peers     *brokerPeers
	ownerDone <-chan struct{}
	*brokerPreference
	pair       engine.V3TestBrokerPair
	pin        peerpin.Revision
	deployment attest.PublicIdentity
	role       engine.V3TestBrokerRole
}

// A change of channel cannot turn registration back on. All successors
// of one enabled choice observe the same irreversible local decision.
type brokerPreference struct {
	disabled chan struct{}
	stop     sync.Once
}

// SelectBrokerRoute is an explicit local action. The context bounds
// selection only. Close disables all orders of this exact choice.
// No service ID, address or channel alone selects a peer.
func (p V3TestBrokerPeers) SelectBrokerRoute(
	ctx context.Context, expected attest.PublicIdentity,
	target engine.V3TestBrokerTarget, a engine.V3TestBrokerAuthority,
	ch engine.V3TestBrokerChannel, id [32]byte,
) (V3TestBrokerRoute, error) {
	var zero V3TestBrokerRoute
	b := p.peers
	if !testing.Testing() || b == nil || !b.pairing ||
		expected == (attest.PublicIdentity{}) {
		return zero, ErrRouting
	}
	o := b.owner
	pin, err := b.pins.Snapshot(ctx)
	if err != nil {
		return zero, err
	}
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if err := o.checkBrokerPin(pin, expected); err != nil {
		return zero, err
	}
	pair, err := b.ledger.CaptureBrokerPair(ctx, pin, target, a, ch, id)
	if err != nil {
		return zero, err
	}
	return V3TestBrokerRoute{choice: &brokerRouteChoice{
		peers: b, ownerDone: o.brokerStop(),
		brokerPreference: &brokerPreference{disabled: make(chan struct{})},
		pin:              pin, pair: pair, deployment: ch.Identity, role: ch.Role,
	}}, nil
}

// Hold the owner book through selection of the matching store epoch.
func (o *localOwner) checkBrokerPin(
	pin peerpin.Revision, expected attest.PublicIdentity,
) error {
	if o.drained != nil {
		return ErrShutdown
	}
	if err := o.available(); err != nil {
		return err
	}
	if pin.Scope != o.book.scope || pin.Number == 0 || !pin.ValidFor(o.book.key) ||
		pin.Identity != expected {
		return ErrPeerKeyMismatch
	}
	return nil
}

func (o *localOwner) brokerStop() <-chan struct{} {
	if o.routeStop == nil {
		o.routeStop = make(chan struct{})
	}
	return o.routeStop
}

func (r V3TestBrokerRoute) Close() {
	if c := r.choice; c != nil {
		c.stop.Do(func() { close(c.disabled) })
	}
}

// The order is one bounded local preparation, separate from the
// user selection and any future channel registration. Even a failed
// preparation spends it. No retry can replenish its caller's clock.
type V3TestBrokerRouteOrder struct {
	routingSecret
	order *brokerRouteOrder
}

type brokerRouteOrder struct {
	routingSecret
	choice   *brokerRouteChoice
	binding  *byte
	canceled <-chan struct{}
	end      time.Time
	spent    atomic.Bool
}

func (r V3TestBrokerRoute) Order(
	ctx context.Context,
) (V3TestBrokerRouteOrder, error) {
	var zero V3TestBrokerRouteOrder
	end, ok := ctx.Deadline()
	done := ctx.Done()
	if r.choice == nil || !ok || end.IsZero() || done == nil {
		return zero, ErrState
	}
	at, err := r.choice.pair.Current()
	if err != nil {
		return zero, err
	}
	q := &brokerRouteOrder{choice: r.choice, canceled: done, end: end}
	if err := q.watch().CheckAt(at); err != nil {
		return zero, err
	}
	return V3TestBrokerRouteOrder{order: q}, nil
}

func (o V3TestBrokerRouteOrder) Discard() {
	if q := o.order; q != nil {
		q.spent.Store(true)
	}
}

// Authorize an individual operation separately from the channel.
// Read only immutable values and close-only signals here. Never call
// the owner, ledger or caller context from the channel lock.
func (q *brokerRouteOrder) decide(
	a engine.V3TestBrokerAuthority, ch engine.V3TestBrokerChannel, id [32]byte,
) (time.Time, error) {
	at, err := q.choice.pair.Decide(a, ch, id)
	if err != nil {
		return time.Time{}, err
	}
	if err := q.watch().CheckAt(at); err != nil {
		return time.Time{}, err
	}
	return at, nil
}

// The role assignments in the service and peer packages are distinct.
// The caller already checked the exact grant. Derive the service ID
// again from its complete authenticated deployment identity.
func pairedBrokerRID(
	local, remote attest.PublicIdentity, root *peerstate.Root,
	ch engine.V3TestBrokerChannel, id [32]byte,
) (brokerRID, error) {
	var side role
	switch ch.Role {
	case engine.V3TestListen:
		side = listener
	case engine.V3TestDial:
		side = dialer
	default:
		return brokerRID{}, ErrRouting
	}
	routes, err := newPairRoutes(local, remote, root[:])
	if err != nil {
		return brokerRID{}, err
	}
	defer routes.discard()
	token, err := routes.broker(brokerService{ch.Identity}, side)
	if err != nil {
		return brokerRID{}, err
	}
	defer token.discard()
	if token.service != id {
		return brokerRID{}, ErrRouting
	}
	return token.rid()
}

// Prepare only after the broker driver reserves preparation capacity.
// Do not hold channel locks while checking the pin or reading the store.
func (o V3TestBrokerRouteOrder) Prepare(
	a engine.V3TestBrokerAuthority, ch engine.V3TestBrokerChannel, id [32]byte,
) (V3TestBrokerRelease, error) {
	var zero V3TestBrokerRelease
	q := o.order
	if q == nil || !q.spent.CompareAndSwap(false, true) {
		return zero, ErrRouting
	}
	if _, err := q.decide(a, ch, id); err != nil {
		return zero, err
	}
	c := q.choice
	owner := c.peers.owner
	owner.book.mu.Lock()
	defer owner.book.mu.Unlock()
	if owner.drained != nil {
		return zero, ErrShutdown
	}
	if err := owner.available(); err != nil {
		return zero, err
	}
	if _, err := q.decide(a, ch, id); err != nil {
		return zero, err
	}
	var rid brokerRID
	var before peerstate.PairRevision
	defer rid.discard()
	var result error
	err := c.peers.ledger.Read(&c.pin, func(l *peerstate.Ledger) error {
		r := l.Peers[c.pin.Identity]
		if !c.pair.Automatic(r) {
			result = peerstate.ErrStale
		} else if _, result = q.decide(a, ch, id); result == nil {
			before = r.PairRevision
			rid, result = pairedBrokerRID(l.Local, c.pin.Identity, &r.Root, ch, id)
		}
		return nil
	})
	if errors.Is(err, ErrPinChanged) {
		return zero, err
	}
	if err != nil {
		return zero, owner.fence(err)
	}
	if result != nil {
		return zero, result
	}
	if _, err := q.decide(a, ch, id); err != nil {
		return zero, err
	}
	return V3TestBrokerRelease{pending: &brokerRelease{
		order: q, rid: rid, before: before,
	}}, nil
}
