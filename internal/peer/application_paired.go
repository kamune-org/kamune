//go:build !kamune_v3_profile || kamune_v3_integration

package peer

import (
	"context"
	"errors"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/relaywire"
)

// One stable direction, determined by both complete identities. A
// saved endpoint never authorizes an alternative direction or peer.
func (a *V3Application) PairedListener(
	r engine.V3Rendezvous,
) (bool, error) {
	o := a.relay.peers.owner
	if r.Pin.Scope != o.book.scope || r.Pin.Number == 0 {
		return false, ErrPinChanged
	}
	side, err := pairOrder(o.book.key.Identity(), r.Pin.Identity)
	return side == pairLo, err
}

func (a *V3Application) pinnedVerifier(
	pin peerpin.Revision, listen bool,
) V3BrokerVerifier {
	local := a.relay.peers.owner.book.key.Identity()
	side := V3BrokerDial
	if listen {
		side = V3BrokerListen
	}
	return func(ctx context.Context, c V3BrokerComparison) error {
		if !c.Pinned || c.Local != local || c.Candidate != pin.Identity ||
			c.Contact != pin.Contact || c.Role != side {
			return ErrVerification
		}
		return peerpin.CheckContext(ctx)
	}
}

func (a *V3Application) PairedRelay(
	ctx context.Context, r engine.V3Rendezvous,
	previous *V3BrokerChat, deny bool, registered func(),
) (V3BrokerChat, error) {
	listen, err := a.PairedListener(r)
	if err != nil {
		return V3BrokerChat{}, err
	}
	t := engine.V3RelayTarget{Address: r.Endpoint.Address,
		Installation: r.Endpoint.Installation, Mode: relaywire.Join}
	if listen {
		t.Mode = relaywire.Create
	}
	return a.openRelay(ctx, t, previous, deny, registered, &r)
}

// Fresh paired New owns no prior session, pool or discovery budget.
// Bind a fresh authenticated channel to this exact selection and give
// its single registration an unforgeable, attempt-local path binding.
func (a *V3Application) PairedBroker(
	parent context.Context, r engine.V3Rendezvous,
	deny bool, connect V3BrokerConnect,
) (V3BrokerChat, engine.V3BrokerOrigin, error) {
	var zero V3BrokerChat
	var origin engine.V3BrokerOrigin
	listen, err := a.PairedListener(r)
	if err != nil || connect == nil {
		return zero, origin, ErrRouting
	}
	target := engine.V3BrokerTarget{Address: r.Endpoint.Address,
		Installation: r.Endpoint.Installation, Automatic: true,
		Role: engine.V3Dial}
	side := dialer
	if listen {
		target.Role, side = engine.V3Listen, listener
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	choice, err := a.relay.brokerChoice(ctx, r.Pin.Identity, target, nil, listen)
	if err != nil {
		return zero, origin, err
	}
	defer choice.Close()
	c := choice.choice
	if !r.Broker(c.pref) {
		return zero, origin, ErrPinChanged
	}
	if err := c.enter(ctx, side); err != nil {
		return zero, origin, err
	}
	b := c.local.peers
	defer b.owner.drivers.Done()
	go func() {
		select {
		case <-c.route.epoch:
		case <-c.route.owner:
		case <-c.disabled:
		case <-ctx.Done():
		}
		cancel()
	}()
	q, setup, err := b.ledger.BeginBrokerTrial(ctx, r.Pin, c.pref)
	if err != nil {
		return zero, origin, err
	}
	defer setup.Cancel()
	s := brokerTrialScope{cancel: cancel}
	bind := func(auth engine.V3BrokerAuthority, ch engine.V3BrokerChannel,
		id [32]byte,
	) (V3BrokerRouteOrder, error) {
		if !s.begin(true) {
			return V3BrokerRouteOrder{}, ErrAssociation
		}
		defer s.mu.Unlock()
		pair, err := b.ledger.BindBrokerTrial(ctx, r.Pin, c.pref, q, auth, ch, id)
		if err != nil {
			s.failure = err
			return s.order, err
		}
		s.order, s.failure = c.boundOrder(ctx, pair, ch.Role)
		if s.failure == nil {
			origin = auth.Origin()
		}
		return s.order, s.failure
	}
	var chat V3BrokerChat
	verify := a.pinnedVerifier(r.Pin, listen)
	consume := func(v V3BrokerPairPath, open V3BrokerOpen) error {
		if !s.begin(false) {
			return ErrAssociation
		}
		defer s.mu.Unlock()
		chat, s.failure = v.pairedNew(
			ctx, c.local, verify, open, s.order.order.binding, deny,
		)
		return s.failure
	}
	err = connect(ctx, setup, bind, consume)
	s.seal()
	if s.invalid.Load() || err == nil && chat.Done() == nil {
		err = errors.Join(ErrAssociation, err)
	}
	if err != nil || s.failure != nil {
		chat.Interrupt()
		return zero, engine.V3BrokerOrigin{}, errors.Join(err, s.failure)
	}
	return chat, origin, nil
}
