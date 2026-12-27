//go:build kamune_v3_integration

package peer

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
)

// One explicit standing preference, independent of its registrations.
// Retain no broker grant or authority. A new channel needs a validated
// rebind of this exact selection to register on the same revision.
type V3TestBrokerStanding struct {
	routingSecret
	state *brokerStanding
}

type brokerStanding struct {
	routingSecret
	ctx        context.Context
	cancel     context.CancelFunc
	stop       func() bool
	binding    *byte
	preference *brokerPreference
	listener   *selectedListener
	local      V3TestBrokerPeers
}

func (r V3TestBrokerRoute) Standing(
	caller context.Context, local V3TestBrokerPeers,
) (V3TestBrokerStanding, error) {
	var zero V3TestBrokerStanding
	if end, ok := caller.Deadline(); !ok || end.IsZero() {
		return zero, ErrState
	}
	s, err := r.selection(local, listener)
	if err != nil {
		return zero, err
	}
	l, err := local.peers.owner.selectListener(s, true)
	if err != nil {
		return zero, err
	}
	if err := peerpin.CheckContext(caller); err != nil {
		l.retire()
		return zero, err
	}
	ctx, cancel := context.WithCancel(caller)
	return V3TestBrokerStanding{state: &brokerStanding{
		ctx: ctx, cancel: cancel, stop: context.AfterFunc(ctx, l.retire),
		binding: new(byte), preference: r.choice.brokerPreference,
		listener: l, local: local,
	}}, nil
}

// Explicit local stop affects waiting and provisional work. Retiring a
// signaling channel alone must never close the peer selection.
func (l V3TestBrokerStanding) Close() {
	if s := l.state; s != nil {
		s.stop()
		s.cancel()
		s.listener.retire()
	}
}

func (l V3TestBrokerStanding) Order(
	r V3TestBrokerRoute,
) (V3TestBrokerRouteOrder, error) {
	var zero V3TestBrokerRouteOrder
	s, c := l.state, r.choice
	if s == nil || c == nil || s.preference != c.brokerPreference {
		return zero, ErrAssociation
	}
	if err := s.live(); err != nil {
		return zero, err
	}
	// Compare immutable selection fields, including the exact epoch.
	// Prepare revalidates the ledger under the book before RID release.
	choice := &s.listener.choice
	if c.peers != s.local.peers || c.ownerDone != choice.owner ||
		c.pin != choice.pin || c.pair.Done() != choice.epoch ||
		c.deployment != choice.deployment || c.role != engine.V3TestListen {
		return zero, ErrAssociation
	}
	order, err := r.Order(s.ctx)
	if err != nil {
		return zero, err
	}
	order.order.binding = s.binding
	return order, nil
}

// No chat ID, grant or reservation leaves the peer. One wait covers
// all registrations and attempts within this original phase.
type V3TestBrokerWait struct {
	routingSecret
	wait *listenerWait
}

func (s *brokerStanding) live() error {
	if s == nil || !s.listener.active() {
		return ErrRouting
	}
	return peerpin.CheckContext(s.ctx)
}

func (l V3TestBrokerStanding) Wait(
	ctx context.Context, previous V3TestBrokerChat, deny bool,
) (V3TestBrokerWait, error) {
	var zero V3TestBrokerWait
	s := l.state
	if err := s.live(); err != nil {
		return zero, err
	}
	q, _, err := previous.search(ctx, s.listener.owner, s.listener.choice, deny)
	if err != nil {
		return zero, err
	}
	if q.wait == nil {
		return zero, ErrState
	}
	go q.awaitShared()
	return V3TestBrokerWait{wait: q.wait}, nil
}

// An observer may leave without canceling the original wait.
func (w V3TestBrokerWait) Attached(ctx context.Context) (bool, error) {
	if w.wait == nil {
		return false, ErrState
	}
	select {
	case <-w.wait.done:
		return w.wait.result == waitAttached, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// Standing listeners may also accept unrelated paired New. A prior
// request must bind a timely window after independent verification.
func (l V3TestBrokerStanding) Accept(
	v V3TestBrokerPairPath, verify V3TestBrokerVerifier, open V3TestBrokerOpen,
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	s := l.state
	if s == nil || open == nil {
		return zero, ErrAssociation
	}
	if err := s.local.acquire(s.ctx, verify); err != nil {
		return zero, err
	}
	defer func() { <-s.local.peers.pending }()
	choice := s.listener.choice
	end, _ := s.ctx.Deadline()
	watch := V3TestBrokerRouteWatch{
		owner: choice.owner, pair: choice.epoch, disabled: choice.listen,
		canceled: s.ctx.Done(), end: end,
	}
	if err := watch.CheckAt(time.Now()); err != nil {
		return zero, err
	}
	x, err := s.listener.prepare(s.ctx, true)
	if err != nil {
		return zero, err
	}
	driver := brokerReconnect{x: x, local: s.local, verify: verify}
	chat, _, err := driver.run(func(ctx context.Context) (reconnectPath, error) {
		return driver.open(ctx, v, s.binding, watch, open)
	})
	return chat, err
}
