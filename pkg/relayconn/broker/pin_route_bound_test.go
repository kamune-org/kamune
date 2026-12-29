//go:build kamune_v3_integration

package broker

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

func pairedFixture(t testing.TB, lowListens, pairOnly bool) (pairFixture, *pairingChat) {
	t.Helper()
	f := pairingFixture(t, lowListens)
	c := f.connect(t, otherAddr)
	c.selectPair(t, true)
	c.authorize(t)
	c.confirm(t)
	if pairOnly {
		c.lo.Interrupt()
		c.hi.Interrupt()
	}
	c.publish(t)
	return f, c
}

func (l inviting) openRoute(t testing.TB, local chatLocal, role engine.V3BrokerRole, addr string) *pinned {
	t.Helper()
	target := pinTarget(t, l.service.local, role)
	target.Automatic = true
	d := pinEndpoint(t, testSocket(t, l.n, netip.MustParseAddrPort(addr)), l.service.local, role)
	p := pinOpen(t, d, pinBegin(t, local.store.Brokers, target, attest.PublicIdentity{}))
	require.New(t).NoError(p.automate())
	return p
}

func (p *pinned) routeFor(t testing.TB, local, remote chatLocal) peer.V3BrokerRoute {
	t.Helper()
	target := pinTarget(t, p.owner.route.remote, p.driver.role)
	q, err := p.selectRoute(t.Context(), local.peers, remote.id, target)
	require.New(t).NoError(err)
	t.Cleanup(q.Close)
	return q
}

func routeOrder(t testing.TB, choice peer.V3BrokerRoute) peer.V3BrokerRouteOrder {
	t.Helper()
	q, err := choice.Order(timedPairCtx(t))
	require.New(t).NoError(err)
	t.Cleanup(q.Discard)
	return q
}

func (p *pinned) deriveRoute(t testing.TB, choice peer.V3BrokerRoute) peer.V3BrokerRID {
	t.Helper()
	a := require.New(t)
	prep, err := p.prepareRoute(routeOrder(t, choice))
	a.NoError(err)
	defer prep.finish()
	got, err := prep.take()
	a.NoError(err)
	a.True(got.RID != ([32]byte{}))
	_, err = prep.take()
	a.ErrorIs(err, peer.ErrRouting)
	return got
}

func (p *pinned) noRouteTraffic(t testing.TB) {
	t.Helper()
	o := p.owner
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	a := require.New(t)
	a.NoError(o.check())
	a.False(p.entering)
	a.Zero(o.ids)
	a.Zero(c.tx)
	a.Zero(c.rx)
	a.Zero(c.window)
	a.Empty(o.live)
	a.Empty(o.late)
	a.Empty(o.results.waiting)
	a.Zero(o.results.launches)
	a.Equal(c.start, c.active)
}

func TestPinnedRouteDirections(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		lowListens, pairOnly bool
	}{
		{"live", true, false},
		{"pair only", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			f, c := pairedFixture(t, tc.lowListens, tc.pairOnly)
			l, d := f.listen, f.dial
			goal := pinTarget(t, f.l.service.local, engine.V3Dial)
			want := errLimit
			if tc.pairOnly {
				// A closed peer stream releases its dedicated socket. Join
				// the signaling retirement before testing the old channel.
				c.redeemer.p.close()
				want = errClosed
			}
			_, err := c.redeemer.p.selectRoute(t.Context(), d.peers, l.id, goal)
			a.ErrorIs(err, want)
			listen := f.l.openRoute(t, l, engine.V3Listen, "192.0.2.80:7410")
			dial := f.l.openRoute(t, d, engine.V3Dial, "192.0.2.81:7411")
			back := f.l.openRoute(t, d, engine.V3Listen, "192.0.2.82:7412")
			returning := f.l.openRoute(t, l, engine.V3Dial, "192.0.2.83:7413")
			first := listen.deriveRoute(t, listen.routeFor(t, l, d))
			defer clear(first.RID[:])
			second := dial.deriveRoute(t, dial.routeFor(t, d, l))
			defer clear(second.RID[:])
			third := back.deriveRoute(t, back.routeFor(t, d, l))
			defer clear(third.RID[:])
			last := returning.deriveRoute(t, returning.routeFor(t, l, d))
			defer clear(last.RID[:])
			a.True(first.RID == second.RID && third.RID == last.RID && first.RID != third.RID)
			original := f.l.deriveRoute(t, f.l.routeFor(t, l, d))
			defer clear(original.RID[:])
			a.True(first.RID == original.RID && first.Life != original.Life)
			for _, p := range []*pinned{listen, dial, back, returning} {
				p.noRouteTraffic(t)
			}
			a.Zero(f.l.service.counts().waiting)
			if tc.pairOnly {
				for _, side := range []chatLocal{l, d} {
					s := side.state(t)
					a.Len(s.Sessions, 1)
					for _, session := range s.Sessions {
						a.True(session.Pool == (peerstate.Root{}) && session.Generation == (peerstate.Generation{}))
					}
				}
			} else {
				c.checkWinner(t, 1)
				c.lo.message(t, c.hi)
			}
		})
	}
}

func TestPinnedRouteChoice(t *testing.T) {
	a := require.New(t)
	f, c := pairedFixture(t, true, false)
	l, d := f.listen, f.dial
	p := f.l.openRoute(t, l, engine.V3Listen, "192.0.2.80:7410")
	goal := pinTarget(t, f.l.service.local, engine.V3Listen)
	_, err := p.selectRoute(t.Context(), d.peers, l.id, goal)
	a.ErrorIs(err, engine.ErrV3Grant)
	_, err = p.selectRoute(t.Context(), l.peers, l.id, goal)
	a.ErrorIs(err, peer.ErrPeerKeyMismatch)
	goal.Role = engine.V3Dial
	_, err = p.selectRoute(t.Context(), l.peers, d.id, goal)
	a.ErrorIs(err, errTrust)
	goal.Role = engine.V3Listen
	goal.Installation[0]++
	_, err = p.selectRoute(t.Context(), l.peers, d.id, goal)
	a.ErrorIs(err, engine.ErrV3Grant)
	goal.Installation[0]--
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = p.selectRoute(ctx, l.peers, d.id, goal)
	a.ErrorIs(err, context.Canceled)
	choice := p.routeFor(t, l, d)
	mixed := routeOrder(t, choice)
	_, err = f.l.prepareRoute(mixed)
	a.ErrorIs(err, engine.ErrV3Grant)
	_, err = p.prepareRoute(mixed)
	a.ErrorIs(err, peer.ErrRouting)
	prep, err := p.prepareRoute(routeOrder(t, choice))
	a.NoError(err)
	defer prep.finish()
	other := routeOrder(t, choice)
	_, err = p.prepareRoute(other)
	a.ErrorIs(err, errFlight)
	_, err = p.invite(t.Context(), uint64(time.Now().Unix()+60))
	a.ErrorIs(err, errFlight)
	for _, v := range []any{prep, prep.held, choice, other} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", v))
		a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
		raw, err := json.Marshal(v)
		a.NoError(err)
		a.Equal(`"[redacted]"`, string(raw))
	}
	choice.Close()
	_, err = prep.take()
	a.ErrorIs(err, peer.ErrRouting)
	prep.finish()
	_, err = p.prepareRoute(other)
	a.ErrorIs(err, peer.ErrRouting)
	p.noRouteTraffic(t)
	reselected := p.routeFor(t, l, d)
	next, err := p.prepareRoute(routeOrder(t, reselected))
	a.NoError(err)
	defer next.finish()
	prep.finish()
	_, err = prep.take()
	a.ErrorIs(err, errFlight)
	f.l.replaceGrant(t, l.store.Brokers, engine.V3Listen)
	_, err = next.take()
	a.Error(err)
	next.finish()
	_, err = reselected.Order(timedPairCtx(t))
	a.ErrorIs(err, engine.ErrV3Grant)
	c.hi.message(t, c.lo)
}

func TestPinnedRouteCapacity(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*clientOwner)
		want error
	}{
		{"room", func(o *clientOwner) { o.c.tx = usage{98, 940}; o.c.rx = usage{98, 929}; o.c.window.top = 98 }, nil},
		{"send last record", func(o *clientOwner) { o.c.tx.records = 99 }, errExhausted},
		{"receive last record", func(o *clientOwner) { o.c.rx.records = 99 }, errExhausted},
		{"send exact bytes", func(o *clientOwner) { o.c.tx.bytes = 941 }, errExhausted},
		{"send short", func(o *clientOwner) { o.c.tx.bytes = 942 }, errExhausted},
		{"receive exact bytes", func(o *clientOwner) { o.c.rx.bytes = 930 }, errExhausted},
		{"receive short", func(o *clientOwner) { o.c.rx.bytes = 931 }, errExhausted},
		{"only old gaps", func(o *clientOwner) { o.c.window.top = 100 }, errExhausted},
		{"last window", func(o *clientOwner) { o.c.window = replayWindow{99, math.MaxUint64} }, errExhausted},
		{"create", func(o *clientOwner) { o.ids.create = math.MaxUint64 }, errExhausted},
		{"operation", func(o *clientOwner) { o.ids.operation = math.MaxUint64 }, errExhausted},
		{"spent dial", func(o *clientOwner) { o.role = roleDial; o.ids.create = 1 }, errLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			c := &channelState{limits: channelLimits{records: 100, bytes: 1000}}
			o := &clientOwner{c: c, role: roleListen}
			tc.edit(o)
			tx, rx, w, ids := c.tx, c.rx, c.window, o.ids
			a.ErrorIs(o.routeCapacity(), tc.want)
			a.True(c.tx == tx && c.rx == rx && c.window == w && o.ids == ids)
		})
	}
}

func TestPinnedRouteRecheck(t *testing.T) {
	a := require.New(t)
	f, _ := pairedFixture(t, true, true)
	p := f.l.openRoute(t, f.listen, engine.V3Listen, "192.0.2.80:7410")
	choice := p.routeFor(t, f.listen, f.dial)
	o := p.owner
	c := o.c
	setLaunches := func(n int) {
		c.mu.Lock()
		o.results.launches = n
		c.mu.Unlock()
	}
	setLaunches(handleLimit - 1)
	q, err := p.prepareRoute(routeOrder(t, choice))
	a.NoError(err)
	defer q.finish()
	setLaunches(handleLimit)
	_, err = q.take()
	a.ErrorIs(err, errLimit)
	setLaunches(0)
	_, err = q.take()
	a.ErrorIs(err, peer.ErrRouting)
	q.finish()
	setLaunches(handleLimit)
	order := routeOrder(t, choice)
	_, err = p.prepareRoute(order)
	a.ErrorIs(err, errLimit)
	setLaunches(0)
	_, err = p.prepareRoute(order)
	a.ErrorIs(err, peer.ErrRouting)
	ctx, cancel := context.WithCancel(timedPairCtx(t))
	defer cancel()
	order, err = choice.Order(ctx)
	a.NoError(err)
	q, err = p.prepareRoute(order)
	a.NoError(err)
	defer q.finish()
	cancel()
	_, err = q.take()
	a.ErrorIs(err, context.Canceled)
	q.finish()
	p.noRouteTraffic(t)
	q, err = p.prepareRoute(routeOrder(t, choice))
	a.NoError(err)
	defer q.finish()
	c.mu.Lock()
	c.tx.records = c.limits.records - 1
	c.mu.Unlock()
	_, err = q.take()
	a.ErrorIs(err, errExhausted)
	q.finish()
	_, err = p.prepareRoute(routeOrder(t, choice))
	a.ErrorIs(err, errExhausted)
	c.mu.Lock()
	defer c.mu.Unlock()
	a.NoError(o.check())
	a.Zero(o.ids)
	a.Zero(c.rx)
	a.Equal(c.limits.records-1, c.tx.records)
	a.Zero(c.tx.bytes)
	a.Equal(c.start, c.active)
}

func TestPinnedRouteCopies(t *testing.T) {
	a := require.New(t)
	f, _ := pairedFixture(t, true, true)
	p := f.l.openRoute(t, f.dial, engine.V3Dial, "192.0.2.81:7411")
	choice := p.routeFor(t, f.dial, f.listen)
	r, err := p.prepareRoute(routeOrder(t, choice))
	a.NoError(err)
	defer r.finish()
	stale := *r
	stale.finish()
	_, err = stale.take()
	a.ErrorIs(err, errFlight)
	var wg sync.WaitGroup
	var used [16]peer.V3BrokerRID
	for i := range used {
		wg.Go(func() { used[i], _ = r.take() })
	}
	wg.Wait()
	success := 0
	for i := range used {
		if used[i].RID != ([32]byte{}) {
			success++
			clear(used[i].RID[:])
		}
	}
	a.Equal(1, success)
	r.finish()
	p.noRouteTraffic(t)
}

func BenchmarkPinnedRoute(b *testing.B) {
	f, _ := pairedFixture(b, true, true)
	p := f.l.openRoute(b, f.listen, engine.V3Listen, "192.0.2.80:7410")
	choice := p.routeFor(b, f.listen, f.dial)
	ctx, cancel := context.WithTimeout(b.Context(), time.Minute)
	defer cancel()
	b.ReportAllocs()
	for b.Loop() {
		order, err := choice.Order(ctx)
		if err != nil {
			b.Fatal(err)
		}
		r, err := p.prepareRoute(order)
		if err != nil {
			b.Fatal(err)
		}
		use, err := r.take()
		clear(use.RID[:])
		r.finish()
		if err != nil {
			b.Fatal(err)
		}
	}
	p.noRouteTraffic(b)
}
