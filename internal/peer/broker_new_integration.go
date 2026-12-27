//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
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
	p, o := x.paired, x.owner
	if _, ok := o.pending[x]; !ok || x.side != listener || !x.resolved ||
		x.slot == nil || x.start.book != o.book || p.current() || x.reserved ||
		x.plan.ApprovedRecovery || x.plan.Result != peerstate.Outcome(stop) ||
		o.book.revision == math.MaxUint64 || p.refusal == 0 ||
		o.book.slot(x.pin.Identity).changed != p.refusal {
		return ErrPairStale
	}
	after := p.before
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

// Stop blocked reads and prompts on loss of the original local policy.
// Invalidation during comparison must wait for the book before deciding
// whether this is the listener's own refusal. Never cancel a committed
// attachment because its registration or selection has since ended.
func (x *setup) watchPaired() func() {
	p := x.paired
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		epoch := p.epoch
		for {
			select {
			case <-stop:
				return
			case <-x.ctx.Done():
				return
			case <-epoch:
				x.owner.book.mu.Lock()
				refusing := p.refusal != 0
				x.owner.book.mu.Unlock()
				if refusing {
					epoch = nil
					continue
				}
			case <-p.owner:
			case <-p.caller:
			case <-p.disabled:
			}
			x.owner.book.mu.Lock()
			if _, ok := x.owner.pending[x]; ok {
				x.cancel()
			}
			x.owner.book.mu.Unlock()
			return
		}
	}()
	return func() { close(stop); <-done }
}

// Bind one fresh setup to the authenticated, immutable ticket. Keep
// broker credentials outside the peer and the peer outside signaling.
func (v V3TestBrokerPairPath) newOrder(
	ctx context.Context, b V3TestBrokerPeers, verify V3TestBrokerVerifier,
) (*brokerPeerOrder, error) {
	p := v.bound
	if p == nil || p.ticket == nil || b.peers == nil || !b.peers.pairing ||
		p.ticket.origin.owner != b.peers.mark || !p.match.bound(p.ticket.side) ||
		p.ticket.origin != p.match.origin || !p.target.Addr().Is4() ||
		p.target.Port() == 0 || p.used.Load() ||
		!p.peerClaim.CompareAndSwap(false, true) {
		return nil, ErrAssociation
	}
	w := p.ticket.watch
	if err := w.CheckAt(time.Now()); err != nil {
		return nil, err
	}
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
) (_ V3TestBrokerChat, err error) {
	var zero V3TestBrokerChat
	p := v.bound
	if open == nil || p == nil || p.ticket == nil {
		return zero, ErrAssociation
	}
	ctx, cancel := context.WithDeadline(ctx, p.ticket.watch.end)
	defer cancel()
	q, err := v.newOrder(ctx, b, verify)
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
	p := v.bound
	stop := q.x.watchPaired()
	defer stop()
	s, err := open(q.x.ctx)
	if err != nil {
		_ = s.Close()
		return zero, err
	}
	if s.spent == nil || !s.spent.CompareAndSwap(false, true) {
		return zero, ErrAssociation
	}
	if s.stream == nil || s.stream.wire.Conn == nil {
		return zero, ErrAssociation
	}
	w := s.stream
	if !p.used.Load() || p.ticket.origin != p.match.origin ||
		!v.Captured(s, w.path.remote) || w.path.remote.Port() == 0 ||
		w.start.Before(p.accepted) || w.start.After(time.Now()) {
		return zero, errors.Join(ErrAssociation, w.wire.Close())
	}
	if err := q.check(q.x.ctx, q.expected); err != nil {
		return zero, errors.Join(err, w.wire.Close())
	}
	if q.x.side == dialer {
		return q.dial(*w)
	}
	d := p.ticket.l.dispatch
	if d == nil {
		return zero, errors.Join(ErrAssociation, w.wire.Close())
	}
	d.mu.Lock()
	pool := d.pool
	d.mu.Unlock()
	if pool == nil {
		return zero, errors.Join(ErrAssociation, w.wire.Close())
	}
	return q.accept(pool, *w)
}
