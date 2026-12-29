//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Resolve only the originally selected grant. The peer owner retains
// the prior session, its local loss witness and all discovery clocks.
func (r V3TestBrokerRoute) selection(
	b V3TestBrokerPeers, side role,
) (retrySelection, error) {
	var s retrySelection
	c := r.choice
	if c == nil || b.peers == nil || c.peers != b.peers ||
		c.brokerPreference == nil {
		return s, ErrAssociation
	}
	switch {
	case side == listener && c.role == engine.V3TestListen:
		s.listen = c.disabled
	case side == dialer && c.role == engine.V3TestDial:
		s.dial = c.disabled
	default:
		return s, ErrRouting
	}
	if _, err := c.pair.Current(); err != nil {
		return s, err
	}
	o := c.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if o.drained != nil {
		return s, ErrShutdown
	}
	if err := o.available(); err != nil {
		return s, err
	}
	s.pins = c.peers.pins
	s.pin, s.owner, s.epoch = c.pin, c.ownerDone, c.pair.Done()
	s.deployment, s.service = c.deployment, viaBroker
	err := o.read(c.pin, func(l *peerstate.Ledger) error {
		rel := l.Peers[c.pin.Identity]
		if !c.pair.Automatic(rel) {
			return ErrPairStale
		}
		s.before = rel.PairRevision
		return nil
	})
	if err != nil {
		return s, err
	}
	if !s.enabled(side) || s.owner == nil || s.owner != o.routeStop {
		return s, ErrRouting
	}
	_, err = c.pair.Current()
	return s, err
}

func (c V3TestBrokerChat) search(
	ctx context.Context, o *localOwner, s retrySelection, deny bool,
) (*ownedSearch, retryDecision, error) {
	if c.directUDP {
		return nil, retryDecision{}, ErrRouting
	}
	position, err := pairOrder(s.before.Local, s.before.Remote)
	if err != nil || position == pairLo && !s.enabled(listener) ||
		position == pairHi && !s.enabled(dialer) {
		return nil, retryDecision{}, ErrRouting
	}
	cause, err := c.r.dropCause()
	if err != nil {
		return nil, retryDecision{}, err
	}
	return o.rediscover(ctx, c.r, c.id, cause, s, deny)
}

// The opener transfers one independently captured stream and releases
// its broker job before returning. No broker job may span verification.
type V3TestBrokerOpen func(context.Context) (V3TestBrokerStream, error)

type V3TestBrokerRegisterDial func(
	context.Context, V3TestBrokerRouteOrder,
) (V3TestBrokerPairPath, V3TestBrokerOpen, error)

// A report only. No ticket or registration is reusable by the caller.
type V3TestBrokerRetry struct {
	Delay                     time.Duration
	Busy, Transient, Attached bool
}

func brokerRetry(d retryDecision) V3TestBrokerRetry {
	return V3TestBrokerRetry{
		Delay: d.delay, Busy: d.action == retryBusy,
		Transient: d.action == retrySameRoute, Attached: d.action == retryAttached,
	}
}

// One already authenticated dedicated channel and one attempt. Never
// turn a retry report into a new clock, registration or use of this
// socket. The service deadline ends at handoff, not at verification.
func (r V3TestBrokerRoute) DialInterrupted(
	ctx context.Context, b V3TestBrokerPeers, previous V3TestBrokerChat,
	deny bool, verify V3TestBrokerVerifier, register V3TestBrokerRegisterDial,
) (V3TestBrokerChat, V3TestBrokerRetry, error) {
	var zero V3TestBrokerChat
	var stop V3TestBrokerRetry
	if register == nil {
		return zero, stop, ErrAssociation
	}
	if err := b.acquire(ctx, verify); err != nil {
		return zero, stop, err
	}
	defer func() { <-b.peers.pending }()
	s, err := r.selection(b, dialer)
	if err != nil {
		return zero, stop, err
	}
	q, d, err := previous.search(ctx, b.peers.owner, s, deny)
	if err != nil || d.action == retryBusy {
		return zero, brokerRetry(d), err
	}
	x, cutoff, d, err := q.prepare(ctx, d.ticket, s)
	if err != nil || x == nil {
		return zero, brokerRetry(d), err
	}
	driver := brokerReconnect{x: x, local: b, verify: verify}
	chat, d, err := driver.run(func(ctx context.Context) (reconnectPath, error) {
		return driver.dial(ctx, r, cutoff, register)
	})
	return chat, brokerRetry(d), err
}

type brokerReconnect struct {
	routingSecret
	x      *setup
	local  V3TestBrokerPeers
	verify V3TestBrokerVerifier
}

func (d brokerReconnect) dial(
	parent context.Context, r V3TestBrokerRoute, cutoff time.Time,
	register V3TestBrokerRegisterDial,
) (reconnectPath, error) {
	ctx, cancel := context.WithDeadline(parent, cutoff)
	defer cancel()
	order, err := r.Order(ctx)
	if err != nil {
		return reconnectPath{}, err
	}
	defer order.Discard()
	order.order.binding = new(byte)
	v, open, err := register(ctx, order)
	if err != nil {
		return reconnectPath{}, err
	}
	return d.open(ctx, v, order.order.binding, order.order.watch(), open)
}

func (d brokerReconnect) open(
	ctx context.Context, v V3TestBrokerPairPath, binding *byte,
	watch V3TestBrokerRouteWatch, open V3TestBrokerOpen,
) (reconnectPath, error) {
	var zero reconnectPath
	x, p := d.x, v.bound
	if open == nil || binding == nil || p == nil || p.ticket == nil ||
		p.ticket.side != x.side || p.ticket.watch != watch {
		return zero, ErrAssociation
	}
	if err := v.claim(d.local, binding); err != nil {
		return zero, err
	}
	q := brokerPeerOrder{
		x: x, peers: d.local.peers, expected: x.pin.Identity, verify: d.verify,
	}
	if err := q.check(ctx, q.expected); err != nil {
		return zero, err
	}
	route := brokerPath(p.target, true, p.match)
	if _, err := x.reconnectPolicy(route, q.compare); err != nil {
		return zero, err
	}
	if err := watch.CheckAt(time.Now()); err != nil {
		return zero, err
	}
	s, err := open(ctx)
	if err != nil {
		if s.stream != nil {
			return zero, errors.Join(err, ErrAssociation, s.Close())
		}
		return zero, err
	}
	w, err := v.capture(s)
	if err != nil {
		return zero, err
	}
	if err := watch.CheckAt(time.Now()); err != nil {
		return zero, errors.Join(err, w.wire.Close())
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return zero, errors.Join(err, w.wire.Close())
	}
	return reconnectPath{
		wire: w.wire, at: w.start, route: w.path, from: brokerTransport,
		pool: v.pool(), verify: q.compare, linger: w.linger,
	}, nil
}

// Join the service watcher before the peer driver starts watching the
// same setup. Only one reader can receive the verified shared window.
func (d brokerReconnect) run(
	acquire func(context.Context) (reconnectPath, error),
) (V3TestBrokerChat, retryDecision, error) {
	var zero V3TestBrokerChat
	x := d.x
	err := x.enter()
	var path reconnectPath
	if err == nil {
		defer x.owner.drivers.Done()
		stop := x.watchPaired()
		path, err = acquire(x.ctx)
		stop()
	}
	if err != nil {
		cause := searchTerminal
		//nolint:errorlint // A mixed result cannot authorize a retry.
		if transient, ok := err.(brokerTrialError); ok {
			cause, err = searchTransport, transient.error
		}
		next, cleanup := x.failRoute(cause)
		return zero, next, errors.Join(err, cleanup)
	}
	r, next, err := x.reconnectPeer(path)
	if err != nil {
		return zero, next, err
	}
	return V3TestBrokerChat{
		r: r.records, id: r.id, reading: new(atomic.Bool),
	}, next, nil
}
