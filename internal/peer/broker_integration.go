//go:build !kamune_v3_profile || kamune_v3_integration

package peer

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Bridge between the two private owners. The broker must
// map its own role codes explicitly and only submit a first locally
// accepted invitation match. No stream here authorizes peer traffic.
type V3BrokerRole byte

const (
	V3BrokerDial   V3BrokerRole = V3BrokerRole(dialer)
	V3BrokerListen V3BrokerRole = V3BrokerRole(listener)
)

type V3BrokerMatch struct {
	routingSecret
	owner                               *byte
	Attempt                             invitation.Attempt
	Expected                            attest.PublicIdentity
	Create                              uint64
	Channel, Reference, Match, Instance [16]byte
	Inviter                             [32]byte
	Role                                V3BrokerRole
	HasInviter                          bool
}

func (m V3BrokerMatch) association(side role) (association, error) {
	if m.Role != V3BrokerRole(side) ||
		m.owner != nil && m.Attempt == (invitation.Attempt{}) ||
		m.Create == 0 || m.Channel == [16]byte{} || m.Reference == [16]byte{} ||
		m.Match == [16]byte{} || m.Instance == [16]byte{} {
		return association{}, ErrAssociation
	}
	var e expectations
	switch side {
	case dialer:
		if !m.HasInviter {
			return association{}, ErrAssociation
		}
		e = e.withDigest(m.Inviter)
		if m.Expected != (attest.PublicIdentity{}) {
			e = e.withPeers(m.Expected)
			if len(e.allowed) != 1 {
				return association{}, ErrPeerKeyMismatch
			}
		}
	case listener:
		if m.HasInviter || m.Inviter != [32]byte{} {
			return association{}, ErrAssociation
		}
		if m.Expected != (attest.PublicIdentity{}) {
			// Only the local peer order can add a listener expectation.
			if m.owner == nil {
				return association{}, ErrAssociation
			}
			e = e.withPeers(m.Expected)
		}
	default:
		return association{}, ErrAssociation
	}
	return association{
		side: side, expected: e, registration: m.Reference, match: m.Match,
		origin: brokerOrigin{
			owner: m.owner, attempt: m.Attempt,
			create: m.Create, channel: m.Channel, instance: m.Instance,
		},
	}, nil
}

// Keep the typed listener private even in the broker driver.
type V3BrokerListener struct {
	routingSecret
	listener *udppath.BrokerListener[association]
	routes   *udppath.BrokerRoutes[brokerRouteKey]
	dispatch *brokerDispatcher
}

func V3ListenBroker(pc net.PacketConn) (V3BrokerListener, error) {
	if pc == nil {
		return V3BrokerListener{}, ErrAssociation
	}
	l, err := udppath.NewBrokerListener[association](pc, udppath.Config{})
	if err != nil {
		return V3BrokerListener{}, err
	}
	return V3BrokerListener{
		listener: l, routes: udppath.NewBrokerRoutes[brokerRouteKey](l),
		dispatch: new(brokerDispatcher),
	}, nil
}

func (l V3BrokerListener) Close() error {
	if l.listener == nil {
		return ErrAssociation
	}
	d := l.dispatch
	d.mu.Lock()
	d.closed = true
	done := d.done
	d.mu.Unlock()
	err := l.listener.Close()
	if done != nil {
		<-done
	}
	return err
}

// Each invitation is independent. There is no reusable route here.
func (l V3BrokerListener) Install(
	m V3BrokerMatch, peer netip.AddrPort, accepted, end time.Time,
	lifetime udppath.BrokerLifetime,
) (udppath.BrokerSlot, error) {
	if l.listener == nil {
		return udppath.BrokerSlot{}, ErrAssociation
	}
	snapshot, err := m.association(listener)
	if err != nil {
		return udppath.BrokerSlot{}, err
	}
	slot := l.listener.Route().Begin()
	err = l.listener.InstallScoped(slot, peer, accepted, end, snapshot, lifetime)
	if err != nil {
		return udppath.BrokerSlot{}, err
	}
	return slot, nil
}

type V3BrokerStream struct {
	routingSecret
	stream *brokerStream
	spent  *atomic.Bool
}

// Validate constraints before starting any network work. This value
// is private to the dial that owns the dedicated socket.
type V3BrokerDialer struct {
	routingSecret
	dial *v3BrokerDial
}

type v3BrokerDial struct {
	peer  netip.AddrPort
	match association
	used  atomic.Bool
}

func (m V3BrokerMatch) Dialer(
	peer netip.AddrPort,
) (V3BrokerDialer, error) {
	if !peer.Addr().Is4() || peer.Port() == 0 {
		return V3BrokerDialer{}, ErrAssociation
	}
	a, err := m.association(dialer)
	if err != nil {
		return V3BrokerDialer{}, err
	}
	return V3BrokerDialer{
		dial: &v3BrokerDial{peer: peer, match: a},
	}, nil
}

// On the first call ownership transfers even on error. A duplicate
// call never touches an already transferred path.
func (d V3BrokerDialer) Open(
	p *udppath.Path,
) (V3BrokerStream, error) {
	if p == nil || d.dial == nil || !d.dial.used.CompareAndSwap(false, true) {
		return V3BrokerStream{}, ErrAssociation
	}
	if d.dial.match.side != dialer ||
		p.RemoteAddr() != d.dial.peer {
		return V3BrokerStream{}, errors.Join(ErrAssociation, p.Close())
	}
	s, err := openBrokerKCP(p, d.dial.match)
	if err != nil {
		return V3BrokerStream{}, err
	}
	return V3BrokerStream{stream: &s, spent: new(atomic.Bool)}, nil
}

func (s V3BrokerStream) Close() error {
	if s.stream == nil || s.spent == nil || !s.spent.CompareAndSwap(false, true) {
		return ErrAssociation
	}
	return s.stream.wire.Close()
}

// Compare the actual captured value without exposing identity material
// or giving the caller any lookup by IP or registration reference.
func (s V3BrokerStream) Captured(
	m V3BrokerMatch, actual netip.AddrPort,
) bool {
	if s.stream == nil || s.stream.path.match == nil {
		return false
	}
	want, err := m.association(s.stream.path.match.side)
	return err == nil && s.captured(want, actual)
}

func (s V3BrokerStream) captured(
	want association, actual netip.AddrPort,
) bool {
	if s.stream == nil || !want.bound(want.side) {
		return false
	}
	p := s.stream.path
	a := p.match
	if !p.broker || !p.returnRoutable || actual != p.remote || a == nil {
		return false
	}
	if !a.bound(want.side) || a.origin != want.origin ||
		a.registration != want.registration ||
		a.match != want.match || a.required != want.required {
		return false
	}
	same := func(e expectations) bool {
		return (e.allowed == nil) == (want.expected.allowed == nil) &&
			maps.Equal(e.allowed, want.expected.allowed) &&
			e.hasDigest == want.expected.hasDigest &&
			e.fingerprint == want.expected.fingerprint
	}
	return same(p.expected) && same(a.expected)
}
