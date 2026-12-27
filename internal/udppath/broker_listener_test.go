package udppath

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

// The real registration owner must supply its private, frozen
// association. Exercise value capture independently of trust policy.
type matchFixture struct {
	registration, match [16]byte
	pin, required       [32]byte
	listener            bool
}

func fixture(id byte) matchFixture {
	return matchFixture{
		registration: [16]byte{id, 1}, match: [16]byte{id, 2},
		pin: [32]byte{id, 3}, required: [32]byte{id, 4}, listener: true,
	}
}

func (m matchFixture) BrokerSnapshot() (matchFixture, bool) {
	return m, m.listener && m.registration != [16]byte{} && m.match != [16]byte{}
}

func matchPeer(n byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, n}), 9000)
}

func matchListener(tb testing.TB, n *udptest.Net, cfg Config) *BrokerListener[matchFixture] {
	tb.Helper()
	a := require.New(tb)
	pc, err := n.Listen("203.0.113.10:0")
	a.NoError(err)
	l, err := NewBrokerListener[matchFixture](pc, cfg)
	a.NoError(err)
	tb.Cleanup(func() { _ = l.Close() })
	return l
}

func installFixture(tb testing.TB, l *BrokerListener[matchFixture], r BrokerRoute, ip, id byte) BrokerSlot {
	tb.Helper()
	slot := r.Begin()
	require.New(tb).NoError(l.Install(slot, matchPeer(ip), l.srv.clk.Now(), time.Time{}, fixture(id)))
	return slot
}

func TestBrokerListenerOwnership(t *testing.T) {
	a := require.New(t)
	n := udptest.New()
	pc, err := n.Listen("203.0.113.10:0")
	a.NoError(err)
	_, err = NewBrokerListener[matchFixture](pc, Config{KnockKey: make([]byte, 32)})
	a.ErrorIs(err, ErrBrokerMatch)
	a.NoError(pc.Close())
	clk := testClock()
	l := matchListener(t, n, Config{Clock: clk})
	other := matchListener(t, n, Config{Clock: clk})
	r := l.Route()
	copyRoute := r
	stale, slot := r.Begin(), copyRoute.Begin()
	end := testEpoch.Add(time.Minute)
	peer := netip.MustParseAddrPort("[::ffff:198.51.100.1]:9000")
	for _, s := range []BrokerSlot{{}, stale, other.Route().Begin()} {
		a.ErrorIs(l.Install(s, peer, testEpoch, end, fixture(1)), ErrBrokerMatch)
		_, ok := s.TakeKick()
		a.False(ok)
		s.Retire()
	}
	for _, bad := range []string{"[::1]:1234", "0.0.0.0:99", "224.0.0.1:123", "198.51.100.1:0"} {
		a.ErrorIs(l.Install(l.Route().Begin(), netip.MustParseAddrPort(bad), testEpoch, end, fixture(1)), ErrBadAddr)
	}
	bad := l.Route().Begin()
	a.ErrorIs(l.Install(bad, peer, testEpoch, end, matchFixture{}), ErrBrokerMatch)
	a.ErrorIs(l.Install(bad, peer, testEpoch, end, fixture(2)), ErrBrokerMatch)
	cancelled := l.Route().Begin()
	cancelled.Retire()
	a.ErrorIs(l.Install(cancelled, peer, testEpoch, end, fixture(1)), ErrBrokerMatch)

	var installed, kicked atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		copied := slot
		wg.Go(func() {
			if l.Install(copied, peer, testEpoch, end, fixture(1)) == nil {
				installed.Add(1)
			}
			if dst, ok := copied.TakeKick(); ok && dst == matchPeer(1) {
				kicked.Add(1)
			}
		})
	}
	wg.Wait()
	a.Equal(int32(1), installed.Load())
	a.Equal(int32(1), kicked.Load())
	first := r.state.installed
	successor := r.Begin()
	a.Same(first, r.state.installed)
	a.NoError(l.Install(successor, matchPeer(2), testEpoch, end, fixture(2)))
	a.Zero(first.secret)
	slot.Retire()
	a.Same(successor.owner, r.state.installed.owner)
	r.Begin()
	_, ok := successor.TakeKick()
	a.False(ok)
	a.NoError(l.Close())
	a.Nil(r.state.installed)
	a.Nil(r.Begin().owner)
	p, got, err := l.Accept()
	a.ErrorIs(err, ErrListenerClosed)
	a.Nil(p)
	a.Zero(got)
}

func TestBrokerListenerTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		clk := testClock()
		l := matchListener(t, udptest.New(), Config{Clock: clk})
		b := l.srv.broker
		var none time.Time
		for _, received := range []time.Time{none, testEpoch.Add(1), testEpoch.Add(-brokerWindow)} {
			a.ErrorIs(l.Install(l.Route().Begin(), matchPeer(1), received, none, fixture(1)), ErrBrokerMatch)
		}
		r := l.Route()
		first := r.Begin()
		a.NoError(l.Install(first, matchPeer(1), testEpoch.Add(-59*time.Second), none, fixture(1)))
		_, ok := first.TakeKick()
		a.False(ok)
		soon := l.Route().Begin()
		a.NoError(l.Install(soon, matchPeer(2), testEpoch, testEpoch.Add(time.Millisecond), fixture(2)))
		clk.Advance(time.Millisecond)
		_, ok = soon.TakeKick()
		a.False(ok)
		a.Len(b.live, 1)
		clk.Set(testEpoch.Add(time.Second - 1))
		a.ErrorIs(l.Install(first, matchPeer(1), clk.Now(), none, fixture(2)), ErrBrokerMatch)
		a.NotNil(r.state.installed)
		clk.Advance(1)
		time.Sleep(time.Second)
		synctest.Wait()
		a.Empty(b.live)
		a.Nil(r.state.installed)
		a.ErrorIs(l.Install(first, matchPeer(1), clk.Now(), none, fixture(1)), ErrBrokerMatch)
		slot := installFixture(t, l, r, 1, 1)
		clk.Advance(-1)
		_, ok = slot.TakeKick()
		a.False(ok)
		a.Empty(b.live)
		a.ErrorIs(l.Install(r.Begin(), matchPeer(1), clk.Now(), none, fixture(2)), ErrBrokerMatch)
		clk.Advance(1)
		installFixture(t, l, r, 1, 3)
	})
}

func TestBrokerListenerCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		clk := testClock()
		l := matchListener(t, udptest.New(), Config{Clock: clk})
		b := l.srv.broker
		// One shared address remains after removing its oldest entry.
		// Stop as soon as a different address leaves entirely.
		one, two, three := l.Route(), l.Route(), l.Route()
		first := installFixture(t, l, one, 1, 1)
		installFixture(t, l, two, 2, 2)
		installFixture(t, l, three, 1, 3)
		for i := 3; i <= brokerIPs; i++ {
			installFixture(t, l, l.Route(), byte(i), byte(i))
		}
		installFixture(t, l, l.Route(), 65, 65)
		a.Nil(one.state.installed)
		a.Nil(two.state.installed)
		a.Same(three.state.installed, b.live[0])
		a.Len(b.live, brokerIPs)
		a.ErrorIs(l.Install(first, matchPeer(1), testEpoch, time.Time{}, fixture(1)), ErrBrokerMatch)

		// Fill one address and refuse its fifth entry. Superseding
		// across IPs must still retire the predecessor on refusal.
		for i := 1; i < brokerPerIP; i++ {
			installFixture(t, l, l.Route(), 3, byte(i))
		}
		rejected := three.Begin()
		a.ErrorIs(l.Install(rejected, matchPeer(3), testEpoch, time.Time{}, fixture(5)), ErrBrokerFull)
		a.Nil(three.state.installed)
		a.Len(b.live, brokerIPs+brokerPerIP-2)
		a.ErrorIs(l.Install(rejected, matchPeer(1), testEpoch, time.Time{}, fixture(5)), ErrBrokerMatch)
		for i := 0; len(b.live) < brokerEntries; i++ {
			installFixture(t, l, l.Route(), byte(4+i%62), byte(i))
		}
		oldest := b.live[0]
		a.ErrorIs(l.Install(l.Route().Begin(), matchPeer(90), testEpoch, time.Time{}, fixture(5)), ErrBrokerFull)
		a.Same(oldest, b.live[0])
		a.Len(b.live, brokerEntries)
		// At the total cap a replacement can use its own slot.
		installFixture(t, l, BrokerRoute{oldest.owner.route}, 90, 42)
		a.Zero(oldest.secret)
		a.Len(b.live, brokerEntries)
		clk.Advance(brokerWindow)
		installFixture(t, l, l.Route(), 3, 9)
		a.Len(b.live, 1)
	})
}

func TestBrokerListenerLifetime(t *testing.T) {
	for _, how := range []string{"missing grant", "missing channel", "no cutoff", "caller", "channel", "grant"} {
		t.Run(how, func(t *testing.T) {
			a := require.New(t)
			l := matchListener(t, udptest.New(), Config{Clock: testClock()})
			caller, channel, grant := make(chan struct{}), make(chan struct{}), make(chan struct{})
			lifetime := BrokerLifetime{Canceled: caller, Channel: channel, Grant: grant}
			end := testEpoch.Add(time.Second)
			var revoke chan struct{}
			switch how {
			case "missing grant":
				lifetime.Grant = nil
			case "missing channel":
				lifetime.Channel = nil
			case "no cutoff":
				end = time.Time{}
			case "caller":
				revoke = caller
			case "channel":
				revoke = channel
			case "grant":
				revoke = grant
			}
			route := l.Route()
			slot := route.Begin()
			install := func(slot BrokerSlot) error {
				return l.InstallScoped(slot, matchPeer(21), testEpoch, end, fixture(1), lifetime)
			}
			if revoke == nil {
				a.ErrorIs(install(slot), ErrBrokerMatch)
				a.ErrorIs(l.Install(slot, matchPeer(21), testEpoch, end, fixture(1)), ErrBrokerMatch)
				return
			}
			a.NoError(install(slot))
			// The slot captures the signals by value.
			lifetimeCopy := lifetime
			lifetime = BrokerLifetime{}
			close(revoke)
			_, ok := slot.TakeKick()
			a.False(ok)
			a.Nil(route.state.installed)
			lifetime = lifetimeCopy
			a.ErrorIs(install(route.Begin()), ErrBrokerMatch)
			a.Nil(route.state.installed)
		})
	}
}
