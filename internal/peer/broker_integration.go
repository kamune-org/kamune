//go:build kamune_v3_integration

package peer

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Test-only bridge between the two private owners. The broker must
// map its own role codes explicitly and only submit a first locally
// accepted invitation match. No stream here authorizes peer traffic.
type V3TestBrokerRole byte

const (
	V3TestBrokerDial   V3TestBrokerRole = V3TestBrokerRole(dialer)
	V3TestBrokerListen V3TestBrokerRole = V3TestBrokerRole(listener)
)

type V3TestBrokerMatch struct {
	routingSecret
	Expected                            attest.PublicIdentity
	Create                              uint64
	Channel, Reference, Match, Instance [16]byte
	Inviter                             [32]byte
	Role                                V3TestBrokerRole
	HasInviter                          bool
}

func (m V3TestBrokerMatch) association(side role) (association, error) {
	if !testing.Testing() || m.Role != V3TestBrokerRole(side) ||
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
		if m.HasInviter || m.Inviter != [32]byte{} ||
			m.Expected != (attest.PublicIdentity{}) {
			return association{}, ErrAssociation
		}
	default:
		return association{}, ErrAssociation
	}
	return association{
		side: side, expected: e, registration: m.Reference, match: m.Match,
		origin: brokerOrigin{
			create: m.Create, channel: m.Channel, instance: m.Instance,
		},
	}, nil
}

// Keep the typed listener private even in the tagged broker driver.
type V3TestBrokerListener struct {
	routingSecret
	listener *udppath.BrokerListener[association]
}

func V3TestListenBroker(pc net.PacketConn) (V3TestBrokerListener, error) {
	if !testing.Testing() || pc == nil {
		return V3TestBrokerListener{}, ErrAssociation
	}
	l, err := udppath.NewBrokerListener[association](pc, udppath.Config{})
	if err != nil {
		return V3TestBrokerListener{}, err
	}
	return V3TestBrokerListener{listener: l}, nil
}

func (l V3TestBrokerListener) Close() error {
	if l.listener == nil {
		return ErrAssociation
	}
	return l.listener.Close()
}

// Each invitation is independent. There is no reusable route here.
func (l V3TestBrokerListener) Install(
	m V3TestBrokerMatch, peer netip.AddrPort, accepted, end time.Time,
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

type V3TestBrokerStream struct {
	routingSecret
	stream *brokerStream
}

func (l V3TestBrokerListener) Accept() (V3TestBrokerStream, error) {
	if l.listener == nil {
		return V3TestBrokerStream{}, ErrAssociation
	}
	s, err := acceptBrokerKCP(l.listener)
	if err != nil {
		return V3TestBrokerStream{}, err
	}
	return V3TestBrokerStream{stream: &s}, nil
}

// Validate constraints before starting any network work. This value
// is private to the dial that owns the dedicated socket.
type V3TestBrokerDialer struct {
	routingSecret
	dial *v3TestBrokerDial
}

type v3TestBrokerDial struct {
	peer  netip.AddrPort
	match association
	used  atomic.Bool
}

func (m V3TestBrokerMatch) Dialer(
	peer netip.AddrPort,
) (V3TestBrokerDialer, error) {
	if !peer.Addr().Is4() || peer.Port() == 0 {
		return V3TestBrokerDialer{}, ErrAssociation
	}
	a, err := m.association(dialer)
	if err != nil {
		return V3TestBrokerDialer{}, err
	}
	return V3TestBrokerDialer{
		dial: &v3TestBrokerDial{peer: peer, match: a},
	}, nil
}

// On the first call ownership transfers even on error. A duplicate
// call never touches an already transferred path.
func (d V3TestBrokerDialer) Open(
	p *udppath.Path,
) (V3TestBrokerStream, error) {
	if p == nil || d.dial == nil || !d.dial.used.CompareAndSwap(false, true) {
		return V3TestBrokerStream{}, ErrAssociation
	}
	if !testing.Testing() || d.dial.match.side != dialer ||
		p.RemoteAddr() != d.dial.peer {
		return V3TestBrokerStream{}, errors.Join(ErrAssociation, p.Close())
	}
	s, err := openBrokerKCP(p, d.dial.match)
	if err != nil {
		return V3TestBrokerStream{}, err
	}
	return V3TestBrokerStream{stream: &s}, nil
}

func (s V3TestBrokerStream) Close() error {
	if s.stream == nil {
		return ErrAssociation
	}
	return s.stream.wire.Close()
}

// Compare the actual captured value without exposing identity material
// or giving the caller any lookup by IP or registration reference.
func (s V3TestBrokerStream) Captured(
	m V3TestBrokerMatch, actual netip.AddrPort,
) bool {
	if s.stream == nil {
		return false
	}
	p := s.stream.path
	a := p.match
	if !p.broker || !p.returnRoutable || actual != p.remote || a == nil {
		return false
	}
	want, err := m.association(a.side)
	if err != nil || a.origin != want.origin ||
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

// A fixed transport test only. Do not expose the untrusted stream.
func (s V3TestBrokerStream) Probe(write bool, deadline time.Time) error {
	if s.stream == nil || deadline.IsZero() {
		return ErrAssociation
	}
	w := s.stream.wire
	if err := w.SetDeadline(deadline); err != nil {
		return err
	}
	if write {
		_, err := w.writeFrame([]byte{1})
		return err
	}
	frame, err := w.readFrame(func(n int) bool { return n == 1 })
	if err != nil {
		return err
	}
	if len(frame) != 1 || frame[0] != 1 {
		return ErrFrame
	}
	return nil
}
