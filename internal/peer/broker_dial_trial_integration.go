//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
)

// The trusted connector alone classifies an observed service or path
// failure. Only this exact result after successful cleanup allows a
// retry. Uncertainty, mixed errors and caller cancellation never do.
var ErrBrokerTransient = errors.New("transient broker attempt failure")

type brokerTrialError struct{ error }

type V3TestBrokerBind func(
	engine.V3TestBrokerAuthority, engine.V3TestBrokerChannel, [32]byte,
) (V3TestBrokerRouteOrder, error)

type V3TestBrokerConsume func(V3TestBrokerPairPath, V3TestBrokerOpen) error

// Synchronous. Start a new dedicated socket, bind the authenticated
// channel once, then pass the exact launch to consume. Resolve all jobs,
// signaling and unused path resources before returning. No broker lock
// may be held at either callback. Never send the peer a registration.
type V3TestBrokerConnect func(
	context.Context, engine.V3TestBrokerSetup, V3TestBrokerBind,
	V3TestBrokerConsume,
) error

// Only the active setup can ask for or bind a service. Check again
// after each store wait, under the same owner lock as the reservation.
func (d brokerReconnect) reserved(
	ctx context.Context, c *brokerDialChoice,
) error {
	x := d.x
	if err := x.live(); err != nil {
		return err
	}
	p := x.paired.reconnect
	if l := p.shared; l != nil {
		if x.side != listener || l.standing || !l.active() ||
			l.choice != c.route || l.owner != x.owner ||
			d.local.peers != c.local.peers || x.pin != c.route.pin {
			return ErrAssociation
		}
		return peerpin.CheckContext(ctx)
	}
	q := p.search
	if q == nil || q.prepared != x || q.selection != c.route ||
		q.clock.stage != findingRoute || !q.clock.current(p.ticket) ||
		d.local.peers != c.local.peers || x.owner != c.local.peers.owner ||
		x.side != dialer || x.owner.held[sessionID(x.plan.Requested)] != x {
		return ErrAssociation
	}
	return peerpin.CheckContext(ctx)
}

func (d brokerReconnect) startTrial(
	ctx context.Context, c *brokerDialChoice,
) (engine.V3TestBrokerTrial, engine.V3TestBrokerSetup, error) {
	x := d.x
	x.owner.book.mu.Lock()
	defer x.owner.book.mu.Unlock()
	if err := d.reserved(ctx, c); err != nil {
		return engine.V3TestBrokerTrial{}, engine.V3TestBrokerSetup{}, err
	}
	q, setup, err := c.local.peers.ledger.BeginBrokerTrial(ctx, x.pin, c.pref)
	if err == nil {
		err = d.reserved(ctx, c)
	}
	if err != nil {
		setup.Cancel()
		return engine.V3TestBrokerTrial{}, engine.V3TestBrokerSetup{}, err
	}
	return q, setup, nil
}

func (d brokerReconnect) bindTrial(
	ctx context.Context, c *brokerDialChoice, q engine.V3TestBrokerTrial,
	a engine.V3TestBrokerAuthority, ch engine.V3TestBrokerChannel, id [32]byte,
) (V3TestBrokerRouteOrder, error) {
	var zero V3TestBrokerRouteOrder
	x := d.x
	x.owner.book.mu.Lock()
	defer x.owner.book.mu.Unlock()
	if err := d.reserved(ctx, c); err != nil {
		return zero, err
	}
	b := c.local.peers
	pair, err := b.ledger.BindBrokerTrial(ctx, x.pin, c.pref, q, a, ch, id)
	if err != nil {
		return zero, err
	}
	if err := d.reserved(ctx, c); err != nil {
		return zero, err
	}
	return c.boundOrder(ctx, pair, ch.Role)
}

func (c *brokerDialChoice) boundOrder(
	ctx context.Context, pair engine.V3TestBrokerPair,
	side engine.V3TestBrokerRole,
) (V3TestBrokerRouteOrder, error) {
	r := V3TestBrokerRoute{choice: &brokerRouteChoice{
		peers: c.local.peers, ownerDone: c.route.owner,
		brokerPreference: c.brokerPreference,
		pin:              c.route.pin, pair: pair, deployment: c.route.deployment, role: side,
	}}
	order, err := r.Order(ctx)
	if err != nil {
		return V3TestBrokerRouteOrder{}, err
	}
	order.order.binding = new(byte)
	return order, nil
}

// Copies of either callback share this scope. Reject concurrent or
// out-of-order calls, including reentry from a path opener. Close joins
// any callback still in flight before the peer can release its claim.
type brokerTrialScope struct {
	routingSecret
	cancel   context.CancelFunc
	order    V3TestBrokerRouteOrder
	failure  error
	path     reconnectPath
	mu       sync.Mutex
	invalid  atomic.Bool
	closed   bool
	consumed bool
}

func (s *brokerTrialScope) begin(binding bool) bool {
	if !s.mu.TryLock() {
		s.invalid.Store(true)
		s.cancel()
		return false
	}
	if s.closed || s.invalid.Load() || s.failure != nil ||
		binding != (s.order.order == nil) || s.consumed {
		s.invalid.Store(true)
		s.mu.Unlock()
		s.cancel()
		return false
	}
	s.consumed = !binding
	return true
}

func (d brokerReconnect) trial(
	parent context.Context, c *brokerDialChoice, cutoff time.Time,
	connect V3TestBrokerConnect,
) (reconnectPath, error) {
	ctx, cancel := context.WithDeadline(parent, cutoff)
	defer cancel()
	q, setup, err := d.startTrial(ctx, c)
	if err != nil {
		return reconnectPath{}, err
	}
	defer setup.Cancel()
	s := brokerTrialScope{cancel: cancel}
	bind := func(a engine.V3TestBrokerAuthority, ch engine.V3TestBrokerChannel,
		id [32]byte,
	) (V3TestBrokerRouteOrder, error) {
		if !s.begin(true) {
			return V3TestBrokerRouteOrder{}, ErrAssociation
		}
		defer s.mu.Unlock()
		s.order, s.failure = d.bindTrial(ctx, c, q, a, ch, id)
		return s.order, s.failure
	}
	consume := func(v V3TestBrokerPairPath, open V3TestBrokerOpen) error {
		if !s.begin(false) {
			return ErrAssociation
		}
		defer s.mu.Unlock()
		o := s.order.order
		s.path, s.failure = d.open(ctx, v, o.binding, o.watch(), open)
		return s.failure
	}
	err = connect(ctx, setup, bind, consume)
	return s.finish(err)
}

func (s *brokerTrialScope) seal() {
	if !s.mu.TryLock() {
		s.invalid.Store(true)
		s.cancel()
		s.mu.Lock()
	}
	s.closed = true
	s.order.Discard()
	s.mu.Unlock()
	s.cancel()
}

// A successful launch alone cannot authorize retry. Keep a local
// refusal or a cleanup failure even if the connector reports otherwise.
//
//nolint:errorlint // A wrapped or joined failure must stop the search.
func (s *brokerTrialScope) finish(err error) (reconnectPath, error) {
	s.seal()
	path, failure := s.path, s.failure
	s.path, s.order = reconnectPath{}, V3TestBrokerRouteOrder{}
	invalid := s.invalid.Load()

	switch {
	case invalid || err == nil && path.wire == nil:
		err = errors.Join(ErrAssociation, failure, err)
	case err == ErrBrokerTransient && path.wire == nil &&
		(failure == nil || failure == ErrBrokerTransient):
		return reconnectPath{}, brokerTrialError{err}
	case failure != nil:
		err = errors.Join(failure, err)
	}
	if err != nil {
		if path.wire != nil {
			err = errors.Join(err, path.wire.Close())
		}
		return reconnectPath{}, err
	}
	return path, nil
}
