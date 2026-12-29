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

func (f *pairFixture) resetBroker(t testing.TB) {
	t.Helper()
	f.l.service.shutdown()
	f.l.service = serve(t, testSocket(t, f.l.n, serverAddr))
}

func trackRestore(t testing.TB, p *pinned, s *pinStanding) {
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

func TestPinnedRestoreLease(t *testing.T) {
	for _, what := range []string{"restart", "occupied"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, ls, _ := registrationClock(t, nil)
				l := newContact(ls, f.listen, f.dial)
				ctx := registrationCtx(t)
				var oldAck []byte
				f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
					if from == serverAddr && to == l.channel.Local && len(b) == 97 {
						oldAck = append([]byte(nil), b...)
					}
					return 1
				})
				s := standingStart(t, ctx, l, l.check.verify)
				synctest.Wait()
				f.l.n.SetFilter(nil)
				h := standingLease(t, ctx, l, 1)
				a.Len(oldAck, 97)
				paths := l.driver.paths
				loss, err := l.signalLoss()
				a.NoError(err)
				<-l.done
				a.ErrorIs(endStanding(t, s), errUncertain)
				a.True(s.published.settled == h.settled)
				a.Nil(l.records.ch.keys)
				a.Len(loss.request.eligible, 1)
				if what == "restart" {
					f.resetBroker(t)
				}
				start := time.Now()
				alias := *s
				alias.origin.caller = registrationCtx(t)
				alias.window = make(chan struct{}, standingWindow)
				alias.origin.verify = nil
				p, reports, err := loss.restore(ctx, &alias, s, s)
				a.NoError(err)
				a.Len(reports, 3)
				a.ErrorIs(reports[0].err, errAssociation)
				a.ErrorIs(reports[2].err, errAssociation)
				a.NoError(reports[1].err)
				next := reports[1].listener
				a.NotNil(next)
				trackRestore(t, p, next)
				synctest.Wait()
				a.GreaterOrEqual(time.Since(start), 250*time.Millisecond)
				a.LessOrEqual(time.Since(start), 300*time.Millisecond)
				a.Same(paths, p.driver.paths)
				a.Same(l.driver, p.driver)
				a.NotEqual(l.channel.Channel, p.channel.Channel)
				a.NotEqual(l.channel.Attempt, p.channel.Attempt)
				a.True(p.channel.Identity == l.channel.Identity)
				a.True(next.window == s.window && next.total == s.total)
				a.EqualValues(1, standingCreates(p))
				a.ErrorIs(<-s.published.settled, errUncertain)
				_, _, err = loss.restore(ctx, s)
				a.ErrorIs(err, errAssociation)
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
					a.ErrorIs(endStanding(t, next), errDenied)
					a.Equal(busy, next.published.end.reason)
					a.EqualValues(refusalRetries+1, standingCreates(p))
					a.Equal(1, f.l.service.counts().waiting)
					a.Empty(next.total)
					return
				}
				a.Equal(1, f.l.service.counts().channels)
				a.Len(next.total, 1)
				left := &newSide{registrationSide: &registrationSide{pinned: p, route: next.origin.route}}
				got := standingLease(t, ctx, left, 1)
				a.False(h == got)
				a.ErrorIs(p.owner.cancel(h), errAssociation)
				a.True(status(t, p.owner, got).lease.After(time.Now()))
				l.route.Close()
				a.ErrorIs(endStanding(t, next), peer.ErrRouting)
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
func TestPinnedRestoreNew(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixture(t, true, false)
	l, d := f.newContacts(t, false)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var calls, kicks atomic.Int32
	entered, resume := make(chan struct{}), make(chan struct{})
	verify := func(ctx context.Context, c peer.V3BrokerComparison) error {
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
		if from == l.channel.Local && to != serverAddr && len(b) == 1 && b[0] == 0 {
			kicks.Add(1)
		}
		return 1
	})
	s := standingStart(t, ctx, l, verify)
	standingLease(t, ctx, l, 1)
	first := standingDial(t, ctx, d)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first verifier missing")
	}
	standingLease(t, ctx, l, 2)
	next := newContact(f.freshDial(t, "192.0.2.81:7470"), f.dial, f.listen)
	second := newResult(t, ctx, standingDial(t, ctx, next))
	a.NoError(second.err)
	standingLease(t, ctx, l, 3)
	a.Eventually(func() bool { return len(s.results) == 1 }, time.Second, time.Millisecond)
	a.Len(s.window, 3)
	loss, err := l.signalLoss()
	a.NoError(err)
	a.ErrorIs(endStanding(t, s), errUncertain)
	a.Len(s.window, 2)
	f.resetBroker(t)
	request, finish := context.WithCancel(ctx)
	defer finish()
	p, reports, err := loss.restore(request, s)
	a.NoError(err)
	finish()
	fresh := reports[0].listener
	trackRestore(t, p, fresh)
	left := &newSide{registrationSide: &registrationSide{pinned: p, route: fresh.origin.route}}
	standingLease(t, ctx, left, 1)
	a.Len(s.window, 3)
	a.Len(fresh.total, 3)
	a.Equal(int32(2), calls.Load())
	a.Equal(int32(2), kicks.Load())
	a.Len(s.results, 1)
	a.Empty(first)
	a.Empty(fresh.results)
	a.NotZero(d.local.state(t).Peers[l.local.id].Markers)

	third := newContact(f.freshDial(t, "192.0.2.81:7471"), f.dial, f.listen)
	y := newResult(t, ctx, standingDial(t, ctx, third))
	a.NoError(y.err)
	standingLease(t, ctx, left, 2)
	a.Len(s.window, standingWindow)
	x := standingResult(t, ctx, fresh)
	a.NoError(x.err)
	a.True(x.transport)
	a.False(x.chat.SameSession(second.chat))
	newTraffic(t, ctx, x.chat, y.chat)
	b := standingResult(t, ctx, s)
	a.NoError(b.err)
	newTraffic(t, ctx, b.chat, second.chat)
	close(resume)
	one := newResult(t, ctx, first)
	v := standingResult(t, ctx, s)
	a.NoError(one.err)
	a.NoError(v.err)
	newTraffic(t, ctx, v.chat, one.chat)
	a.Equal(int32(3), calls.Load())
	a.Equal(int32(3), kicks.Load())
	a.NoError(ctx.Err())
	a.ErrorIs(<-s.published.settled, errUncertain)
	// The stale stop must not affect a successor's registration.
	s.stop()
	a.Len(fresh.total, 1)
	a.Equal(1, f.l.service.counts().waiting)
	fresh.stop()
	a.ErrorIs(endStanding(t, fresh), context.Canceled)
	a.NoError(<-fresh.published.settled)
	a.Empty(s.total)
	a.Zero(f.l.service.counts().waiting)
	a.Zero(l.local.state(t).Peers[d.local.id].Markers)
	a.Zero(d.local.state(t).Peers[l.local.id].Markers)
	newTraffic(t, ctx, prior.lo.V3BrokerChat, prior.hi.V3BrokerChat)
	newTraffic(t, ctx, x.chat, y.chat)
}

// Measure local setup after a broker restart, including the real
// stagger, both hybrid proofs and a verified fresh lease. Exclude
// construction and teardown of synthetic stores and endpoints.
func BenchmarkPinnedRestore(b *testing.B) {
	t := &newSample{B: b}
	b.Cleanup(t.finish)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		a := require.New(b)
		f, ls, _ := registrationClock(t, nil)
		l := newContact(ls, f.listen, f.dial)
		ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
		t.Cleanup(cancel)
		s := standingStart(t, ctx, l, l.check.verify)
		standingLease(t, ctx, l, 1)
		f.resetBroker(t)
		b.StartTimer()
		loss, err := l.signalLoss()
		a.NoError(err)
		p, results, err := loss.restore(ctx, s)
		a.NoError(err)
		next := results[0].listener
		left := &newSide{registrationSide: &registrationSide{pinned: p, route: next.origin.route}}
		standingLease(t, ctx, left, 1)
		b.StopTimer()
		trackRestore(t, p, next)
		a.ErrorIs(<-s.published.settled, errUncertain)
		next.stop()
		a.ErrorIs(endStanding(t, next), context.Canceled)
		a.NoError(<-next.published.settled)
		a.Empty(next.total)
		t.finish()
		b.StartTimer()
	}
}
