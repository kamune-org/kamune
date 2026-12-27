//go:build kamune_v3_integration

package peer

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/pkg/attest"
)

// A local route key persists across channels, owner incarnations and
// pin and pair revisions. Only a generation change makes a new route
// for the same identities and service direction.
type brokerRouteKey struct {
	routingSecret
	pair       peerstate.PairID
	generation peerstate.Generation
	service    [32]byte
	side       role
}

func (p brokerPairOrigin) listenerRoute() brokerRouteKey {
	return brokerRouteKey{
		pair: p.before.PairID, generation: p.before.Generation,
		service: p.service, side: listener,
	}
}

// Make the order when transferring the RID. Retain no authority,
// ledger, pin scope, route selection, token, RID or caller context.
type V3TestBrokerPathOrder struct {
	routingSecret
	order *brokerPathOrder
}

type brokerPathOrder struct {
	routingSecret
	binding *byte
	watch   V3TestBrokerRouteWatch
	origin  brokerOrigin
	side    role
	used    atomic.Bool
}

func (x *brokerRelease) pathOrder(
	ch engine.V3TestBrokerChannel, id [32]byte,
) V3TestBrokerPathOrder {
	c := x.order.choice
	var side role
	switch ch.Role {
	case engine.V3TestListen:
		side = listener
	case engine.V3TestDial:
		side = dialer
	default:
		return V3TestBrokerPathOrder{}
	}
	p := brokerPairOrigin{
		order: new(byte), before: x.before, pin: c.pin.Number,
		contact: c.pin.Contact, service: id,
	}
	return V3TestBrokerPathOrder{order: &brokerPathOrder{
		side: side, watch: x.order.watch(), binding: x.order.binding,
		origin: brokerOrigin{
			owner: c.peers.mark, pair: p, channel: ch.Channel,
		},
	}}
}

// A local equality key for serializing standing and individual orders.
// Use the same route as UDP admission. No peer owner, activation,
// selection, registration credential or per-order mark escapes.
type V3TestBrokerListenerKey struct{ brokerRouteKey }

func (p V3TestBrokerPathOrder) ListenerKey() (V3TestBrokerListenerKey, error) {
	x := p.order
	if x == nil || x.side != listener || x.used.Load() {
		return V3TestBrokerListenerKey{}, ErrAssociation
	}
	return V3TestBrokerListenerKey{x.origin.pair.listenerRoute()}, nil
}

// The listener's route book belongs to its socket, never the current
// signaling channel. A dialer has a dedicated socket and no admission.
type V3TestBrokerPairSlot struct {
	routingSecret
	ticket *brokerPairTicket
}

type brokerPairTicket struct {
	routingSecret
	binding    *byte
	l          V3TestBrokerListener
	slot       udppath.BrokerSlot
	life       udppath.BrokerLifetime
	registered time.Time
	watch      V3TestBrokerRouteWatch
	origin     brokerOrigin
	side       role
	used       atomic.Bool
}

// Call at first protected Register handoff only. Observe the same
// authority decision as the broker. No peer or store lock is taken.
func (p V3TestBrokerPathOrder) Reserve(
	l V3TestBrokerListener, side V3TestBrokerRole, id [32]byte,
	ch [16]byte, create uint64, check udppath.BrokerDecision,
) (V3TestBrokerPairSlot, error) {
	var zero V3TestBrokerPairSlot
	x := p.order
	if x == nil || !x.used.CompareAndSwap(false, true) ||
		role(side) != x.side || x.origin.channel != ch ||
		x.origin.pair.service != id || ch == [16]byte{} || create == 0 {
		return zero, ErrAssociation
	}
	if err := x.watch.CheckAt(check.Checked); err != nil {
		return zero, err
	}
	t := &brokerPairTicket{
		l: l, watch: x.watch, origin: x.origin, side: x.side, binding: x.binding,
	}
	t.origin.create = create
	w := t.watch
	check.Lifetime.Owner, check.Lifetime.Pair = w.owner, w.pair
	check.Lifetime.Disabled, check.Lifetime.Caller = w.disabled, w.canceled
	if w.end.Before(check.Cutoff) {
		check.Cutoff = w.end
	}
	t.life = check.Lifetime
	t.life.Canceled = nil // The first write's child ends on publication.
	if t.side == listener {
		d := l.dispatch
		if d == nil || l.listener == nil || l.routes == nil {
			return zero, ErrAssociation
		}
		d.mu.Lock()
		if d.manual || d.closed {
			d.mu.Unlock()
			return zero, ErrAssociation
		}
		d.managed = true
		d.mu.Unlock()
		var err error
		t.slot, err = l.routes.Reserve(t.origin.pair.listenerRoute(), check)
		if err != nil {
			return zero, err
		}
		t.registered = t.slot.Registered()
	} else {
		t.registered = time.Now()
		if t.side != dialer || l != (V3TestBrokerListener{}) ||
			!check.Live(t.registered) {
			return zero, ErrAssociation
		}
	}
	return V3TestBrokerPairSlot{ticket: t}, nil
}

func (r V3TestBrokerPairSlot) Registered() time.Time {
	if r.ticket == nil {
		return time.Time{}
	}
	return r.ticket.registered
}

func (r V3TestBrokerPairSlot) Retire() {
	if t := r.ticket; t != nil {
		t.used.Store(true)
		t.slot.Retire()
	}
}

func (r V3TestBrokerPairSlot) Superseded() <-chan struct{} {
	if t := r.ticket; t != nil {
		return t.slot.Superseded()
	}
	return nil
}

func (t *brokerPairTicket) association(
	m V3TestBrokerMatch,
) (association, error) {
	if m.Role != V3TestBrokerRole(t.side) || m.Channel != t.origin.channel ||
		m.Create != t.origin.create || m.Instance != [16]byte{} ||
		m.owner != nil || m.Attempt != (invitation.Attempt{}) ||
		m.Inviter != [32]byte{} || m.HasInviter ||
		m.Expected != (attest.PublicIdentity{}) {
		return association{}, ErrAssociation
	}
	before := t.origin.pair.before
	a := association{
		origin: t.origin, side: t.side, required: generation(before.Generation),
		expected:     expectations{}.withPeers(before.Remote),
		registration: m.Reference, match: m.Match,
	}
	if !a.bound(t.side) {
		return association{}, ErrAssociation
	}
	return a, nil
}

// A locally accepted match can only open the corresponding path.
// It is never itself evidence of the identity at the remote address.
type V3TestBrokerPairPath struct {
	routingSecret
	bound *brokerPairPath
}

type brokerPairPath struct {
	routingSecret
	delivery  udppath.BrokerDelivery[association]
	ticket    *brokerPairTicket
	target    netip.AddrPort
	accepted  time.Time
	match     association
	used      atomic.Bool
	peerClaim atomic.Bool
}

// Run during authenticated delivery before publication or a writer
// wait. All original loss signals are also polled at path insertion.
func (r V3TestBrokerPairSlot) Match(
	m V3TestBrokerMatch, peer netip.AddrPort, checked, cutoff time.Time,
) (V3TestBrokerPairPath, error) {
	var zero V3TestBrokerPairPath
	t := r.ticket
	if t == nil || !peer.Addr().Is4() || peer.Port() == 0 ||
		checked.Before(t.registered) {
		return zero, ErrAssociation
	}
	a, err := t.association(m)
	if err != nil {
		return zero, err
	}
	w := t.watch
	if w.end.Before(cutoff) {
		cutoff = w.end
	}
	if err := w.CheckAt(checked); err != nil {
		return zero, err
	}
	if !t.used.CompareAndSwap(false, true) {
		return zero, ErrAssociation
	}
	p := &brokerPairPath{ticket: t, target: peer, match: a}
	if t.side == listener {
		p.delivery, err = t.l.listener.Match(
			t.slot, peer, checked, cutoff, a, t.life,
		)
		if err != nil {
			return zero, err
		}
		p.accepted = p.delivery.Accepted()
	} else {
		decision := udppath.BrokerDecision{
			Checked: checked, Cutoff: cutoff, Lifetime: t.life,
		}
		p.accepted = time.Now()
		if !decision.Live(p.accepted) {
			return zero, ErrAssociation
		}
	}
	return V3TestBrokerPairPath{bound: p}, nil
}

func (v V3TestBrokerPairPath) Accepted() time.Time {
	if v.bound == nil {
		return time.Time{}
	}
	return v.bound.accepted
}

// Compare the exact local binding again when transferring a result.
func (v V3TestBrokerPairPath) Matches(
	r V3TestBrokerPairSlot, m V3TestBrokerMatch, addr netip.AddrPort,
) bool {
	p := v.bound
	if p == nil || r.ticket == nil || r.ticket != p.ticket ||
		p.target != addr || p.used.Load() {
		return false
	}
	a, err := r.ticket.association(m)
	return err == nil && a.registration == p.match.registration &&
		a.match == p.match.match && a.origin == p.match.origin &&
		p.match.bound(a.side)
}

func (v V3TestBrokerPairPath) Dialer() (V3TestBrokerDialer, error) {
	p := v.bound
	if p == nil || p.match.side != dialer ||
		!p.used.CompareAndSwap(false, true) {
		return V3TestBrokerDialer{}, ErrAssociation
	}
	return V3TestBrokerDialer{dial: &v3TestBrokerDial{
		match: p.match, peer: p.target,
	}}, nil
}

// A fixed test-only check of the exact stream association. The remote
// source port on the listener can differ from the broker observation.
func (v V3TestBrokerPairPath) Captured(
	s V3TestBrokerStream, actual netip.AddrPort,
) bool {
	p := v.bound
	return p != nil && actual.Addr() == p.target.Addr() &&
		(p.match.side == listener || actual == p.target) &&
		s.captured(p.match, actual)
}

// Install only after reserving the shared writer. It is safe to
// release the broker launch job when the kick callback returns.
// Insertion transfers the association and its own deadline to RFC008.
type V3TestBrokerInstall func(
	end time.Time, canceled <-chan struct{},
) (udppath.BrokerSlot, error)

func (v V3TestBrokerPairPath) Accept(
	ctx context.Context, l V3TestBrokerListener, end time.Time,
	kick func(V3TestBrokerInstall) error,
) (V3TestBrokerStream, error) {
	var zero V3TestBrokerStream
	p := v.bound
	if p == nil || p.match.side != listener || p.ticket.l != l ||
		kick == nil || end.IsZero() || !p.used.CompareAndSwap(false, true) {
		return zero, ErrAssociation
	}
	slot := p.ticket.slot
	defer slot.Retire()
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	w, err := l.waiter(p.match, p.target)
	if err != nil {
		return zero, err
	}
	err = kick(func(
		deadline time.Time, canceled <-chan struct{},
	) (udppath.BrokerSlot, error) {
		if p.ticket.watch.end.Before(deadline) {
			deadline = p.ticket.watch.end
		}
		if end.Before(deadline) {
			deadline = end
		}
		if err := p.delivery.Install(deadline, canceled); err != nil {
			return udppath.BrokerSlot{}, err
		}
		return slot, nil
	})
	if err == nil {
		err = waitForPath(ctx, w, slot, end)
	}
	s, err := l.dispatch.take(w, err)
	if err != nil {
		return zero, err
	}
	return V3TestBrokerStream{stream: &s, spent: new(atomic.Bool)}, nil
}
