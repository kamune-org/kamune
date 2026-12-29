//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"time"
)

// The local binding is separate from the association. An ordinary
// New cannot spend a prior-ID or shared-listener path, or vice versa.
func (v V3TestBrokerPairPath) claim(b V3TestBrokerPeers, binding *byte) error {
	p := v.bound
	if p == nil || p.ticket == nil || p.ticket.binding != binding ||
		b.peers == nil || !b.peers.pairing ||
		p.ticket.origin.owner != b.peers.mark || !p.match.bound(p.ticket.side) ||
		p.ticket.origin != p.match.origin || !p.target.Addr().Is4() ||
		p.target.Port() == 0 || p.used.Load() ||
		!p.peerClaim.CompareAndSwap(false, true) {
		return ErrAssociation
	}
	return p.ticket.watch.CheckAt(time.Now())
}

// Bind one fresh setup to the authenticated, immutable ticket. Keep
// broker credentials outside the peer and the peer outside signaling.
func (v V3TestBrokerPairPath) newOrder(
	ctx context.Context, b V3TestBrokerPeers, verify V3TestBrokerVerifier,
	binding *byte, deny bool,
) (*brokerPeerOrder, error) {
	if err := v.claim(b, binding); err != nil {
		return nil, err
	}
	p := v.bound
	w := p.ticket.watch
	x, err := b.setup(ctx, p.ticket.side, verify)
	if err != nil {
		return nil, err
	}
	origin := p.ticket.origin.pair
	q := &brokerPeerOrder{
		x: x, peers: b.peers, expected: origin.before.Remote, verify: verify,
	}
	o := x.owner
	o.book.mu.Lock()
	x.plan.DenyFallback = deny
	x.paired = &pairedSetup{
		before: origin.before, epoch: w.pair, owner: w.owner,
		disabled: w.disabled, caller: w.canceled, end: w.end,
	}
	if x.pin.Scope != o.book.scope || x.pin.Identity != q.expected ||
		x.pin.Contact != origin.contact || x.pin.Number != origin.pin ||
		o.book.key.Identity() != origin.before.Local || w.owner != o.routeStop {
		err = ErrPeerKeyMismatch
	} else {
		err = q.checkLocked(ctx, x.pin, q.expected)
	}
	o.book.mu.Unlock()
	if err != nil {
		return nil, errors.Join(err, q.release())
	}
	return q, nil
}

// New checks before admission, then spends one KCP handoff. The open
// callback must release the broker job before returning. The original
// caller and local selection still govern the handshake.
func (v V3TestBrokerPairPath) New(
	ctx context.Context, b V3TestBrokerPeers, verify V3TestBrokerVerifier,
	open func(context.Context) (V3TestBrokerStream, error),
) (V3TestBrokerChat, error) {
	return v.pairedNew(ctx, b, verify, open, nil, true)
}

func (v V3TestBrokerPairPath) pairedNew(
	ctx context.Context, b V3TestBrokerPeers, verify V3TestBrokerVerifier,
	open V3TestBrokerOpen, binding *byte, deny bool,
) (_ V3TestBrokerChat, err error) {
	var zero V3TestBrokerChat
	p := v.bound
	if open == nil || p == nil || p.ticket == nil {
		return zero, ErrAssociation
	}
	ctx, cancel := context.WithDeadline(ctx, p.ticket.watch.end)
	defer cancel()
	q, err := v.newOrder(ctx, b, verify, binding, deny)
	if err != nil {
		return zero, err
	}
	defer func() { err = errors.Join(err, q.release()) }()
	return q.runNew(v, open)
}

func (q *brokerPeerOrder) runNew(
	v V3TestBrokerPairPath,
	open func(context.Context) (V3TestBrokerStream, error),
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	stop := q.x.watchPaired()
	defer stop()
	s, err := open(q.x.ctx)
	if err != nil {
		_ = s.Close()
		return zero, err
	}
	w, err := v.capture(s)
	if err != nil {
		return zero, err
	}
	if err := q.check(q.x.ctx, q.expected); err != nil {
		return zero, errors.Join(err, w.wire.Close())
	}
	if q.x.side == dialer {
		return q.dial(*w)
	}
	pool := v.pool()
	if pool == nil {
		return zero, errors.Join(ErrAssociation, w.wire.Close())
	}
	return q.accept(pool, *w)
}

func (v V3TestBrokerPairPath) capture(
	s V3TestBrokerStream,
) (*brokerStream, error) {
	p := v.bound
	if s.spent == nil || !s.spent.CompareAndSwap(false, true) {
		return nil, ErrAssociation
	}
	if s.stream == nil || s.stream.wire.Conn == nil {
		return nil, ErrAssociation
	}
	w := s.stream
	if !p.used.Load() || p.ticket.origin != p.match.origin ||
		!v.Captured(s, w.path.remote) || w.path.remote.Port() == 0 ||
		w.start.Before(p.accepted) || w.start.After(time.Now()) {
		return nil, errors.Join(ErrAssociation, w.wire.Close())
	}
	return w, nil
}

func (v V3TestBrokerPairPath) pool() *admission {
	d := v.bound.ticket.l.dispatch
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pool
}
