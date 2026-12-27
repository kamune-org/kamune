//go:build kamune_v3_integration

package broker

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

func (f *pairFixtureV3) resetBroker(t testing.TB) {
	t.Helper()
	f.l.service.shutdown()
	f.l.service = serveV3(t, socketV3(t, f.l.n, serverAddrV3))
}

func trackRestoreV3(t testing.TB, p *pinnedV3, s *pinStandingV3) {
	t.Helper()
	t.Cleanup(func() {
		s.stop()
		for {
			v, err := s.next(context.Background())
			if err != nil {
				break
			}
			v.chat.Interrupt()
		}
		p.close()
	})
}

func TestV3PinnedRestoreLease(t *testing.T) {
	for _, what := range []string{"restart", "occupied"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, ls, _ := registrationClockV3(t, nil)
				l := newContactV3(ls, f.listen, f.dial)
				ctx := registrationCtxV3(t)
				var oldAck []byte
				f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
					if from == serverAddrV3 && to == l.channel.Local && len(b) == 97 {
						oldAck = append([]byte(nil), b...)
					}
					return 1
				})
				s := standingStartV3(t, ctx, l, l.check.verify)
				synctest.Wait()
				f.l.n.SetFilter(nil)
				h := standingLeaseV3(t, ctx, l, 1)
				a.Len(oldAck, 97)
				paths := l.driver.paths
				loss, err := l.signalLoss()
				a.NoError(err)
				<-l.done
				a.ErrorIs(endStandingV3(t, s), errV3Uncertain)
				a.True(s.published.settled == h.settled)
				a.Nil(l.records.ch.keys)
				a.Len(loss.request.eligible, 1)
				if what == "restart" {
					f.resetBroker(t)
				}
				start := time.Now()
				alias := *s
				alias.origin.caller = registrationCtxV3(t)
				alias.window = make(chan struct{}, standingWindowV3)
				alias.origin.verify = nil
				p, reports, err := loss.restore(ctx, &alias, s, s)
				a.NoError(err)
				a.Len(reports, 3)
				a.ErrorIs(reports[0].err, errV3Association)
				a.ErrorIs(reports[2].err, errV3Association)
				a.NoError(reports[1].err)
				next := reports[1].listener
				a.NotNil(next)
				trackRestoreV3(t, p, next)
				synctest.Wait()
				a.GreaterOrEqual(time.Since(start), 250*time.Millisecond)
				a.LessOrEqual(time.Since(start), 300*time.Millisecond)
				a.Same(paths, p.driver.paths)
				a.Same(l.driver, p.driver)
				a.NotEqual(l.channel.Channel, p.channel.Channel)
				a.NotEqual(l.channel.Attempt, p.channel.Attempt)
				a.True(p.channel.Identity == l.channel.Identity)
				a.True(next.window == s.window && next.total == s.total)
				a.EqualValues(1, standingCreatesV3(p))
				a.ErrorIs(<-s.published.settled, errV3Uncertain)
				_, _, err = loss.restore(ctx, s)
				a.ErrorIs(err, errV3Association)
				_, err = l.signalLoss()
				a.Error(err)
				s.stop()
				_, err = l.route.Order(ctx)
				a.ErrorIs(err, engine.ErrV3Grant)
				_, err = f.l.service.pc.WriteTo(oldAck, net.UDPAddrFromAddrPort(p.channel.Local))
				a.NoError(err)
				synctest.Wait()
				a.Equal(1, f.l.service.counts().waiting)
				if what == "occupied" {
					time.Sleep(4 * time.Second)
					synctest.Wait()
					a.ErrorIs(endStandingV3(t, next), errV3Denied)
					a.Equal(v3Busy, next.published.end.reason)
					a.EqualValues(v3RefusalRetries+1, standingCreatesV3(p))
					a.Equal(1, f.l.service.counts().waiting)
					a.Empty(next.total)
					return
				}
				a.Equal(1, f.l.service.counts().channels)
				a.Len(next.total, 1)
				left := &newSideV3{registrationSideV3: &registrationSideV3{pinnedV3: p, route: next.origin.route}}
				got := standingLeaseV3(t, ctx, left, 1)
				a.False(h == got)
				a.ErrorIs(p.owner.cancel(h), errV3Association)
				a.True(statusV3(t, p.owner, got).lease.After(time.Now()))
				l.route.Close()
				a.ErrorIs(endStandingV3(t, next), peer.ErrRouting)
				a.NoError(<-next.published.settled)
				a.Empty(next.total)
				a.Zero(f.l.service.counts().waiting)
			})
		})
	}
}

// One interrupted channel, a verifier already running and an unread
// outcome. None can consume a second setup, change a previous path's
// peer constraints or obtain credit from a different listener.
func TestV3PinnedRestoreNew(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixtureV3(t, true, false)
	l, d := f.newContacts(t, false)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var calls, kicks atomic.Int32
	entered, resume := make(chan struct{}), make(chan struct{})
	verify := func(ctx context.Context, c peer.V3TestBrokerComparison) error {
		if c != l.check.want {
			return peer.ErrVerification
		}
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-resume:
			case <-ctx.Done():
			}
		}
		return ctx.Err()
	}
	f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
		if from == l.channel.Local && to != serverAddrV3 && len(b) == 1 && b[0] == 0 {
			kicks.Add(1)
		}
		return 1
	})
	s := standingStartV3(t, ctx, l, verify)
	standingLeaseV3(t, ctx, l, 1)
	first := standingDialV3(t, ctx, d)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first verifier missing")
	}
	standingLeaseV3(t, ctx, l, 2)
	next := newContactV3(f.freshDial(t, "192.0.2.81:7470"), f.dial, f.listen)
	second := newResultV3(t, ctx, standingDialV3(t, ctx, next))
	a.NoError(second.err)
	standingLeaseV3(t, ctx, l, 3)
	a.Eventually(func() bool { return len(s.results) == 1 }, time.Second, time.Millisecond)
	a.Len(s.window, 3)
	loss, err := l.signalLoss()
	a.NoError(err)
	a.ErrorIs(endStandingV3(t, s), errV3Uncertain)
	a.Len(s.window, 2)
	f.resetBroker(t)
	request, finish := context.WithCancel(ctx)
	defer finish()
	p, reports, err := loss.restore(request, s)
	a.NoError(err)
	finish()
	fresh := reports[0].listener
	trackRestoreV3(t, p, fresh)
	left := &newSideV3{registrationSideV3: &registrationSideV3{pinnedV3: p, route: fresh.origin.route}}
	standingLeaseV3(t, ctx, left, 1)
	a.Len(s.window, 3)
	a.Len(fresh.total, 3)
	a.Equal(int32(2), calls.Load())
	a.Equal(int32(2), kicks.Load())
	a.Len(s.results, 1)
	a.Empty(first)
	a.Empty(fresh.results)
	a.NotZero(d.local.state(t).Peers[l.local.id].Markers)

	third := newContactV3(f.freshDial(t, "192.0.2.81:7471"), f.dial, f.listen)
	y := newResultV3(t, ctx, standingDialV3(t, ctx, third))
	a.NoError(y.err)
	standingLeaseV3(t, ctx, left, 2)
	a.Len(s.window, standingWindowV3)
	x := standingResultV3(t, ctx, fresh)
	a.NoError(x.err)
	a.True(x.transport)
	a.False(x.chat.SameSession(second.chat))
	newTrafficV3(t, ctx, x.chat, y.chat)
	b := standingResultV3(t, ctx, s)
	a.NoError(b.err)
	newTrafficV3(t, ctx, b.chat, second.chat)
	close(resume)
	one := newResultV3(t, ctx, first)
	v := standingResultV3(t, ctx, s)
	a.NoError(one.err)
	a.NoError(v.err)
	newTrafficV3(t, ctx, v.chat, one.chat)
	a.Equal(int32(3), calls.Load())
	a.Equal(int32(3), kicks.Load())
	a.NoError(ctx.Err())
	a.ErrorIs(<-s.published.settled, errV3Uncertain)
	// The stale stop must not affect a successor's registration.
	s.stop()
	a.Len(fresh.total, 1)
	a.Equal(1, f.l.service.counts().waiting)
	fresh.stop()
	a.ErrorIs(endStandingV3(t, fresh), context.Canceled)
	a.NoError(<-fresh.published.settled)
	a.Empty(s.total)
	a.Zero(f.l.service.counts().waiting)
	a.Zero(l.local.state(t).Peers[d.local.id].Markers)
	a.Zero(d.local.state(t).Peers[l.local.id].Markers)
	newTrafficV3(t, ctx, prior.lo.V3TestBrokerChat, prior.hi.V3TestBrokerChat)
	newTrafficV3(t, ctx, x.chat, y.chat)
}

// Measure local setup after a broker restart, including the real
// stagger, both hybrid proofs and a verified fresh lease. Exclude
// construction and teardown of synthetic stores and endpoints.
func BenchmarkV3PinnedRestore(b *testing.B) {
	t := &newSampleV3{B: b}
	b.Cleanup(t.finish)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		a := require.New(b)
		f, ls, _ := registrationClockV3(t, nil)
		l := newContactV3(ls, f.listen, f.dial)
		ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
		t.Cleanup(cancel)
		s := standingStartV3(t, ctx, l, l.check.verify)
		standingLeaseV3(t, ctx, l, 1)
		f.resetBroker(t)
		b.StartTimer()
		loss, err := l.signalLoss()
		a.NoError(err)
		p, results, err := loss.restore(ctx, s)
		a.NoError(err)
		next := results[0].listener
		left := &newSideV3{registrationSideV3: &registrationSideV3{pinnedV3: p, route: next.origin.route}}
		standingLeaseV3(t, ctx, left, 1)
		b.StopTimer()
		trackRestoreV3(t, p, next)
		a.ErrorIs(<-s.published.settled, errV3Uncertain)
		next.stop()
		a.ErrorIs(endStandingV3(t, next), context.Canceled)
		a.NoError(<-next.published.settled)
		a.Empty(next.total)
		t.finish()
		b.StartTimer()
	}
}
