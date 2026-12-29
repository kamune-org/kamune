//go:build !kamune_v3_profile || kamune_v3_integration

package peer

import (
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// One short-lived transfer. The driver must take or discard even if
// its local capacity, policy or channel changes during preparation.
type BrokerRelease struct {
	routingSecret
	pending *brokerRelease
}

type brokerRelease struct {
	routingSecret
	order  *brokerRouteOrder
	before peerstate.PairRevision
	rid    brokerRID
	used   atomic.Bool
}

func (p BrokerRelease) Discard() {
	if x := p.pending; x != nil && x.used.CompareAndSwap(false, true) {
		x.rid.discard()
	}
}

// Only the private broker driver may handle RID. Clear after use.
// Retain the opaque decision separately through operation completion.
type BrokerRID struct {
	routingSecret
	Life BrokerRouteLife
	Path BrokerPathOrder
	RID  [32]byte
}

type BrokerRouteLife struct {
	routingSecret
	order *brokerRouteOrder
}

func (p BrokerRelease) Take(
	a engine.BrokerAuthority, ch engine.BrokerChannel, id [32]byte,
) (BrokerRID, error) {
	var zero BrokerRID
	x := p.pending
	if x == nil || !x.used.CompareAndSwap(false, true) {
		return zero, ErrRouting
	}
	defer x.rid.discard()
	life := BrokerRouteLife{order: x.order}
	if _, err := life.Decide(a, ch, id); err != nil {
		return zero, err
	}
	path := x.pathOrder(ch, id)
	return BrokerRID{Life: life, Path: path, RID: x.rid.value}, nil
}

func (r BrokerRouteLife) Decide(
	a engine.BrokerAuthority, ch engine.BrokerChannel, id [32]byte,
) (time.Time, error) {
	if r.order == nil {
		return time.Time{}, ErrRouting
	}
	return r.order.decide(a, ch, id)
}
