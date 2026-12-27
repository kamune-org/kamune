//go:build kamune_v3_integration

package peer

import (
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// One short-lived transfer. The driver must take or discard even if
// its local capacity, policy or channel changes during preparation.
type V3TestBrokerRelease struct {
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

func (p V3TestBrokerRelease) Discard() {
	if x := p.pending; x != nil && x.used.CompareAndSwap(false, true) {
		x.rid.discard()
	}
}

// Only the private broker driver may handle RID. Clear after use.
// Retain the opaque decision separately through operation completion.
type V3TestBrokerRID struct {
	routingSecret
	Life V3TestBrokerRouteLife
	Path V3TestBrokerPathOrder
	RID  [32]byte
}

type V3TestBrokerRouteLife struct {
	routingSecret
	order *brokerRouteOrder
}

func (p V3TestBrokerRelease) Take(
	a engine.V3TestBrokerAuthority, ch engine.V3TestBrokerChannel, id [32]byte,
) (V3TestBrokerRID, error) {
	var zero V3TestBrokerRID
	x := p.pending
	if x == nil || !x.used.CompareAndSwap(false, true) {
		return zero, ErrRouting
	}
	defer x.rid.discard()
	life := V3TestBrokerRouteLife{order: x.order}
	if _, err := life.Decide(a, ch, id); err != nil {
		return zero, err
	}
	path := x.pathOrder(ch, id)
	return V3TestBrokerRID{Life: life, Path: path, RID: x.rid.value}, nil
}

func (r V3TestBrokerRouteLife) Decide(
	a engine.V3TestBrokerAuthority, ch engine.V3TestBrokerChannel, id [32]byte,
) (time.Time, error) {
	if r.order == nil {
		return time.Time{}, ErrRouting
	}
	return r.order.decide(a, ch, id)
}
