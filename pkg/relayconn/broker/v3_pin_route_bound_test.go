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

func pairedFixtureV3(t testing.TB, lowListens, pairOnly bool) (pairFixtureV3, *pairingChatV3) {
	t.Helper()
	f := pairingFixtureV3(t, lowListens)
	c := f.connect(t, otherAddrV3)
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

func (l invitingV3) openRoute(t testing.TB, local chatLocalV3, role engine.V3TestBrokerRole, addr string) *pinnedV3 {
	t.Helper()
	target := pinTargetV3(t, l.service.local, role)
	target.Automatic = true
	d := pinEndpointV3(t, socketV3(t, l.n, netip.MustParseAddrPort(addr)), l.service.local, role)
	p := pinOpenV3(t, d, pinBeginV3(t, local.store.Brokers, target, attest.PublicIdentity{}))
	require.New(t).NoError(p.automate())
	return p
}

func (p *pinnedV3) routeFor(t testing.TB, local, remote chatLocalV3) peer.V3TestBrokerRoute {
	t.Helper()
	target := pinTargetV3(t, p.owner.route.remote, p.driver.role)
	q, err := p.selectRoute(t.Context(), local.peers, remote.id, target)
	require.New(t).NoError(err)
	t.Cleanup(q.Close)
	return q
}

func routeOrderV3(t testing.TB, choice peer.V3TestBrokerRoute) peer.V3TestBrokerRouteOrder {
	t.Helper()
	q, err := choice.Order(timedPairCtxV3(t))
	require.New(t).NoError(err)
	t.Cleanup(q.Discard)
	return q
}

func (p *pinnedV3) deriveRoute(t testing.TB, choice peer.V3TestBrokerRoute) peer.V3TestBrokerRID {
	t.Helper()
	a := require.New(t)
	prep, err := p.prepareRoute(routeOrderV3(t, choice))
	a.NoError(err)
	defer prep.finish()
	got, err := prep.take()
	a.NoError(err)
	a.True(got.RID != ([32]byte{}))
	_, err = prep.take()
	a.ErrorIs(err, peer.ErrRouting)
	return got
}

func (p *pinnedV3) noRouteTraffic(t testing.TB) {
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

func TestV3PinnedRouteDirections(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		lowListens, pairOnly bool
	}{
		{"live", true, false},
		{"pair only", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			f, c := pairedFixtureV3(t, tc.lowListens, tc.pairOnly)
			l, d := f.listen, f.dial
			goal := pinTargetV3(t, f.l.service.local, engine.V3TestDial)
			want := errV3Limit
			if tc.pairOnly {
				// A closed peer stream releases its dedicated socket. Join
				// the signaling retirement before testing the old channel.
				c.redeemer.p.close()
				want = errV3Closed
			}
			_, err := c.redeemer.p.selectRoute(t.Context(), d.peers, l.id, goal)
			a.ErrorIs(err, want)
			listen := f.l.openRoute(t, l, engine.V3TestListen, "192.0.2.80:7410")
			dial := f.l.openRoute(t, d, engine.V3TestDial, "192.0.2.81:7411")
			back := f.l.openRoute(t, d, engine.V3TestListen, "192.0.2.82:7412")
			returning := f.l.openRoute(t, l, engine.V3TestDial, "192.0.2.83:7413")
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
			for _, p := range []*pinnedV3{listen, dial, back, returning} {
				p.noRouteTraffic(t)
			}
			a.Zero(f.l.service.counts().waiting)
			if tc.pairOnly {
				for _, side := range []chatLocalV3{l, d} {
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

func TestV3PinnedRouteChoice(t *testing.T) {
	a := require.New(t)
	f, c := pairedFixtureV3(t, true, false)
	l, d := f.listen, f.dial
	p := f.l.openRoute(t, l, engine.V3TestListen, "192.0.2.80:7410")
	goal := pinTargetV3(t, f.l.service.local, engine.V3TestListen)
	_, err := p.selectRoute(t.Context(), d.peers, l.id, goal)
	a.ErrorIs(err, engine.ErrV3Grant)
	_, err = p.selectRoute(t.Context(), l.peers, l.id, goal)
	a.ErrorIs(err, peer.ErrPeerKeyMismatch)
	goal.Role = engine.V3TestDial
	_, err = p.selectRoute(t.Context(), l.peers, d.id, goal)
	a.ErrorIs(err, errV3Trust)
	goal.Role = engine.V3TestListen
	goal.Installation[0]++
	_, err = p.selectRoute(t.Context(), l.peers, d.id, goal)
	a.ErrorIs(err, engine.ErrV3Grant)
	goal.Installation[0]--
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = p.selectRoute(ctx, l.peers, d.id, goal)
	a.ErrorIs(err, context.Canceled)
	choice := p.routeFor(t, l, d)
	mixed := routeOrderV3(t, choice)
	_, err = f.l.prepareRoute(mixed)
	a.ErrorIs(err, engine.ErrV3Grant)
	_, err = p.prepareRoute(mixed)
	a.ErrorIs(err, peer.ErrRouting)
	prep, err := p.prepareRoute(routeOrderV3(t, choice))
	a.NoError(err)
	defer prep.finish()
	other := routeOrderV3(t, choice)
	_, err = p.prepareRoute(other)
	a.ErrorIs(err, errV3Flight)
	_, err = p.invite(t.Context(), uint64(time.Now().Unix()+60))
	a.ErrorIs(err, errV3Flight)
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
	next, err := p.prepareRoute(routeOrderV3(t, reselected))
	a.NoError(err)
	defer next.finish()
	prep.finish()
	_, err = prep.take()
	a.ErrorIs(err, errV3Flight)
	f.l.replaceGrant(t, l.store.Brokers, engine.V3TestListen)
	_, err = next.take()
	a.Error(err)
	next.finish()
	_, err = reselected.Order(timedPairCtxV3(t))
	a.ErrorIs(err, engine.ErrV3Grant)
	c.hi.message(t, c.lo)
}

func TestV3PinnedRouteCapacity(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*v3ClientOwner)
		want error
	}{
		{"room", func(o *v3ClientOwner) { o.c.tx = v3Usage{98, 940}; o.c.rx = v3Usage{98, 929}; o.c.window.top = 98 }, nil},
		{"send last record", func(o *v3ClientOwner) { o.c.tx.records = 99 }, errV3Exhausted},
		{"receive last record", func(o *v3ClientOwner) { o.c.rx.records = 99 }, errV3Exhausted},
		{"send exact bytes", func(o *v3ClientOwner) { o.c.tx.bytes = 941 }, errV3Exhausted},
		{"send short", func(o *v3ClientOwner) { o.c.tx.bytes = 942 }, errV3Exhausted},
		{"receive exact bytes", func(o *v3ClientOwner) { o.c.rx.bytes = 930 }, errV3Exhausted},
		{"receive short", func(o *v3ClientOwner) { o.c.rx.bytes = 931 }, errV3Exhausted},
		{"only old gaps", func(o *v3ClientOwner) { o.c.window.top = 100 }, errV3Exhausted},
		{"last window", func(o *v3ClientOwner) { o.c.window = v3Window{99, math.MaxUint64} }, errV3Exhausted},
		{"create", func(o *v3ClientOwner) { o.ids.create = math.MaxUint64 }, errV3Exhausted},
		{"operation", func(o *v3ClientOwner) { o.ids.operation = math.MaxUint64 }, errV3Exhausted},
		{"spent dial", func(o *v3ClientOwner) { o.role = v3Dial; o.ids.create = 1 }, errV3Limit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			c := &v3Channel{limits: v3Limits{records: 100, bytes: 1000}}
			o := &v3ClientOwner{c: c, role: v3Listen}
			tc.edit(o)
			tx, rx, w, ids := c.tx, c.rx, c.window, o.ids
			a.ErrorIs(o.routeCapacity(), tc.want)
			a.True(c.tx == tx && c.rx == rx && c.window == w && o.ids == ids)
		})
	}
}

func TestV3PinnedRouteRecheck(t *testing.T) {
	a := require.New(t)
	f, _ := pairedFixtureV3(t, true, true)
	p := f.l.openRoute(t, f.listen, engine.V3TestListen, "192.0.2.80:7410")
	choice := p.routeFor(t, f.listen, f.dial)
	o := p.owner
	c := o.c
	setLaunches := func(n int) {
		c.mu.Lock()
		o.results.launches = n
		c.mu.Unlock()
	}
	setLaunches(v3HandleLimit - 1)
	q, err := p.prepareRoute(routeOrderV3(t, choice))
	a.NoError(err)
	defer q.finish()
	setLaunches(v3HandleLimit)
	_, err = q.take()
	a.ErrorIs(err, errV3Limit)
	setLaunches(0)
	_, err = q.take()
	a.ErrorIs(err, peer.ErrRouting)
	q.finish()
	setLaunches(v3HandleLimit)
	order := routeOrderV3(t, choice)
	_, err = p.prepareRoute(order)
	a.ErrorIs(err, errV3Limit)
	setLaunches(0)
	_, err = p.prepareRoute(order)
	a.ErrorIs(err, peer.ErrRouting)
	ctx, cancel := context.WithCancel(timedPairCtxV3(t))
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
	q, err = p.prepareRoute(routeOrderV3(t, choice))
	a.NoError(err)
	defer q.finish()
	c.mu.Lock()
	c.tx.records = c.limits.records - 1
	c.mu.Unlock()
	_, err = q.take()
	a.ErrorIs(err, errV3Exhausted)
	q.finish()
	_, err = p.prepareRoute(routeOrderV3(t, choice))
	a.ErrorIs(err, errV3Exhausted)
	c.mu.Lock()
	defer c.mu.Unlock()
	a.NoError(o.check())
	a.Zero(o.ids)
	a.Zero(c.rx)
	a.Equal(c.limits.records-1, c.tx.records)
	a.Zero(c.tx.bytes)
	a.Equal(c.start, c.active)
}

func TestV3PinnedRouteCopies(t *testing.T) {
	a := require.New(t)
	f, _ := pairedFixtureV3(t, true, true)
	p := f.l.openRoute(t, f.dial, engine.V3TestDial, "192.0.2.81:7411")
	choice := p.routeFor(t, f.dial, f.listen)
	r, err := p.prepareRoute(routeOrderV3(t, choice))
	a.NoError(err)
	defer r.finish()
	stale := *r
	stale.finish()
	_, err = stale.take()
	a.ErrorIs(err, errV3Flight)
	var wg sync.WaitGroup
	var used [16]peer.V3TestBrokerRID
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

func BenchmarkV3PinnedRoute(b *testing.B) {
	f, _ := pairedFixtureV3(b, true, true)
	p := f.l.openRoute(b, f.listen, engine.V3TestListen, "192.0.2.80:7410")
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
