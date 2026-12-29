//go:build kamune_v3_integration && (darwin || linux || windows)

package broker

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

// Drop only the first match's INIT datagrams. Both broker handshakes,
// both matches, all COOKIEs and the next peer path use kernel UDP.
type freshSocketV3 struct {
	net.PacketConn
	drop             bool
	closed           atomic.Bool
	inits            int
	attempt, channel v3ID
	cid              [4]byte
}

func (s *freshSocketV3) WriteTo(raw []byte, to net.Addr) (int, error) {
	dst, _ := udpAddressV3(to)
	if dst == serverAddrV3 {
		if env, err := parseV3(raw); err == nil {
			switch env.kind {
			case v3Probe:
				s.attempt = env.id
			case v3Record:
				s.channel = env.id
			}
		}
	} else if len(raw) >= 8 && raw[0] == 3 {
		s.inits++
		copy(s.cid[:], raw[4:8])
		if s.drop {
			return len(raw), nil
		}
	}
	return s.PacketConn.WriteTo(raw, to)
}

func (s *freshSocketV3) Close() error {
	err := s.PacketConn.Close()
	s.closed.Store(true)
	return err
}

func TestV3PinnedFreshDialNative(t *testing.T) {
	a := require.New(t)
	_, prior := pairedFixtureV3(t, false, false)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	loseChatV3(t, ctx, prior)
	low, high := prior.lo.local, prior.hi.local
	next := netip.MustParseAddrPort("192.0.2.2:2901")
	pcs := nativePeerSocketsV3(t, next)
	service := serveV3(t, pcs[serverAddrV3])
	l := newChannelV3(t, pcs[clientAddrV3], low, engine.V3TestListen).pairedContact(t, low, high)
	s := standingStartV3(t, ctx, l, l.check.verify)
	standingLeaseV3(t, ctx, l, 1)
	wait, err := s.wait(ctx, prior.lo.V3TestBrokerChat, false)
	a.NoError(err)
	target := pinTargetV3(t, serverAddrV3, engine.V3TestDial)
	target.Automatic = true
	choice, err := high.peers.SelectBrokerDial(ctx, low.id, target)
	a.NoError(err)
	defer choice.Close()
	policy, err := (v3AddressConfig{}).bind(serverAddrV3, nil)
	a.NoError(err)
	pcs1 := &freshSocketV3{PacketConn: pcs[otherAddrV3], drop: true}
	pcs2 := &freshSocketV3{PacketConn: pcs[next]}
	attempts := 0
	var first time.Time
	d := pinFreshDialV3{policy: policy, socket: func(context.Context) (net.PacketConn, error) {
		attempts++
		switch attempts {
		case 1:
			first = time.Now()
			return pcs1, nil
		case 2:
			a.True(pcs1.closed.Load())
			a.GreaterOrEqual(time.Since(first), 2*time.Second)
			return pcs2, nil
		}
		return nil, errV3Flight
	}}
	verify := &chatCheckV3{want: peer.V3TestBrokerComparison{
		Contact: [16]byte{1},
		Local:   high.id, Candidate: low.id, Role: peer.V3TestBrokerDial, Pinned: true,
	}}
	x, report, err := choice.Dial(ctx, prior.hi.V3TestBrokerChat, true, verify.verify, d.connect)
	a.NoError(err)
	t.Cleanup(x.Interrupt)
	a.Equal(peer.V3TestBrokerDialReport{Attempts: 2, Transient: 1, Attached: true}, report)
	a.Equal(2, attempts)
	a.Equal(3, pcs1.inits)
	a.Positive(pcs2.inits)
	a.NotZero(pcs1.attempt)
	a.NotZero(pcs1.channel)
	a.NotZero(pcs1.cid)
	a.NotZero(pcs2.attempt)
	a.NotZero(pcs2.channel)
	a.NotZero(pcs2.cid)
	a.True(pcs1.attempt != pcs2.attempt && pcs1.channel != pcs2.channel && pcs1.cid != pcs2.cid)
	a.False(pcs2.closed.Load())
	a.True(x.SameSession(prior.hi.V3TestBrokerChat))
	ok, err := wait.Attached(ctx)
	a.NoError(err)
	a.True(ok)
	y := standingResultV3(t, ctx, s)
	if y.err != nil && !y.transport {
		y = standingResultV3(t, ctx, s)
	}
	a.NoError(y.err)
	a.Equal(int32(1), verify.calls.Load())
	a.Equal(int32(1), l.check.calls.Load())
	standingLeaseV3(t, ctx, l, 3)
	s.stop()
	a.ErrorIs(endStandingV3(t, s), context.Canceled)
	a.NoError(l.driver.paths.close(ctx))
	service.shutdown()
	choice.Close()
	newTrafficV3(t, ctx, x, y.chat)
}
