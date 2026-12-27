//go:build kamune_v3_integration

package peer

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
)

// An original selection waiting for an explicitly requested fresh
// setup. The broker must separately establish that the old standing
// registration was live at local signaling loss. No RID or order.
type V3TestBrokerRestore struct {
	routingSecret
	request *brokerRestore
}

type brokerRestore struct {
	routingSecret
	choice *brokerRouteChoice
	watch  V3TestBrokerRouteWatch
	spent  atomic.Bool
}

func (r V3TestBrokerRoute) PrepareRestore(
	ctx context.Context, local V3TestBrokerPeers, loss engine.V3TestBrokerRestart,
) (V3TestBrokerRestore, error) {
	var zero V3TestBrokerRestore
	c := r.choice
	end, ok := ctx.Deadline()
	if !ok || c == nil || local.peers == nil || c.peers != local.peers {
		return zero, ErrAssociation
	}
	order := brokerRouteOrder{choice: c, canceled: ctx.Done(), end: end}
	w := order.watch()
	if err := w.CheckAt(time.Now()); err != nil {
		return zero, err
	}
	o := c.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if o.drained != nil {
		return zero, ErrShutdown
	}
	if err := o.available(); err != nil {
		return zero, err
	}
	err := c.peers.ledger.CheckBrokerRestart(ctx, c.pin, c.pair, loss)
	if err != nil {
		return zero, err
	}
	if err := w.CheckAt(time.Now()); err != nil {
		return zero, err
	}
	return V3TestBrokerRestore{request: &brokerRestore{choice: c, watch: w}}, nil
}

func (r V3TestBrokerRestore) Watch() V3TestBrokerRouteWatch {
	if r.request == nil {
		return V3TestBrokerRouteWatch{}
	}
	return r.request.watch
}

// Spend once, including on failure. Only the original owner and caller
// can take the new choice. Keep its activation independent of the old
// grant while sharing the original local preference.
func (r V3TestBrokerRestore) Rebind(
	ctx context.Context, local V3TestBrokerPeers, a engine.V3TestBrokerAuthority,
	ch engine.V3TestBrokerChannel, id [32]byte,
) (V3TestBrokerRoute, error) {
	var zero V3TestBrokerRoute
	q := r.request
	if q == nil || !q.spent.CompareAndSwap(false, true) {
		return zero, ErrAssociation
	}
	c := q.choice
	end, ok := ctx.Deadline()
	if c.peers != local.peers || !ok || end != q.watch.end ||
		ctx.Done() != q.watch.canceled {
		return zero, ErrAssociation
	}
	if err := q.watch.CheckAt(time.Now()); err != nil {
		return zero, err
	}
	o := c.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if o.drained != nil {
		return zero, ErrShutdown
	}
	if err := o.available(); err != nil {
		return zero, err
	}
	pair, err := c.peers.ledger.RebindBrokerPair(ctx, c.pin, c.pair, a, ch, id)
	if err != nil {
		return zero, err
	}
	if err := q.watch.CheckAt(time.Now()); err != nil {
		return zero, err
	}
	return V3TestBrokerRoute{choice: &brokerRouteChoice{
		peers: c.peers, ownerDone: c.ownerDone, brokerPreference: c.brokerPreference,
		pin: c.pin, pair: pair, deployment: c.deployment, role: c.role,
	}}, nil
}
