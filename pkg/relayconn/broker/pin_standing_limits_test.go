//go:build kamune_v3_integration

package broker

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peer"
)

// Ignore the listener's kicks. A new authenticated match supersedes
// only the earlier admission. Unread results remain charged.
func TestPinnedStandingWindow(t *testing.T) {
	for _, what := range []string{"read", "disable", "channel", "global"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, ls, _ := registrationClock(t, nil)
				l := newContact(ls, f.listen, f.dial)
				ctx := registrationCtx(t)
				var kicks atomic.Int32
				f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
					if from == l.channel.Local && to != f.l.service.local && len(b) == 1 && b[0] == 0 {
						kicks.Add(1)
					}
					return 1
				})
				s := standingStart(t, ctx, l, l.check.verify)
				synctest.Wait()
				for i := range standingWindow {
					a.Len(s.window, i+1)
					a.Len(s.total, i+1)
					a.Equal(1, f.l.service.counts().waiting)
					d := f.freshDial(t, fmt.Sprintf("192.0.2.82:%d", 7450+i))
					d.start(t, ctx)
					synctest.Wait()
					a.NoError(d.await(ctx, d.h, false))
					d.close()
					synctest.Wait()
					a.EqualValues(i+1, kicks.Load())
				}
				time.Sleep(10 * time.Second)
				synctest.Wait()
				a.EqualValues(standingWindow, standingCreates(l.pinned))
				a.Zero(f.l.service.counts().waiting)
				a.Len(s.results, standingWindow)
				a.Len(s.total, standingWindow)
				a.Zero(l.check.calls.Load())
				_, err := l.registerRoute(ctx, routeOrder(t, l.route))
				a.ErrorIs(err, errFlight)
				read := func() {
					v := standingResult(t, ctx, s)
					a.Error(v.err)
					a.False(v.transport)
					a.Zero(v.chat)
				}
				left := standingWindow
				switch what {
				case "read":
					read()
					left--
					synctest.Wait()
					a.EqualValues(standingWindow+1, standingCreates(l.pinned))
					a.Equal(1, f.l.service.counts().waiting)
					a.Len(s.window, standingWindow)
					s.stop()
					a.ErrorIs(endStanding(t, s), context.Canceled)
				case "disable":
					l.route.Close()
					a.ErrorIs(endStanding(t, s), peer.ErrRouting)
				case "channel":
					l.close()
					a.ErrorIs(endStanding(t, s), errClosed)
				case "global":
					// Hold all remaining socket slots as unrelated workers.
					// A consumer returns one slot as it reads. Saturation
					// at a dispatch boundary is tested separately below.
					for len(s.total) < cap(s.total) {
						s.total <- struct{}{}
					}
					read()
					left--
					synctest.Wait()
					a.Len(s.total, handleLimit)
					a.EqualValues(standingWindow+1, standingCreates(l.pinned))
					s.stop()
					a.ErrorIs(endStanding(t, s), context.Canceled)
					for range handleLimit - standingWindow {
						<-s.total
					}
				}
				if left == standingWindow {
					a.True(s.published.end.complete)
					a.EqualValues(opMatched, s.published.end.response)
					a.EqualValues(standingWindow, standingCreates(l.pinned))
				}
				a.NoError(<-s.published.settled)
				for range left {
					read()
				}
				_, err = s.next(ctx)
				a.ErrorIs(err, s.err)
				a.Empty(s.results)
				a.Empty(s.window)
				a.Empty(s.total)
				a.Zero(f.l.service.counts().waiting)
				a.EqualValues(standingWindow, kicks.Load())
			})
		})
	}
}

func TestPinnedStandingCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, ls, d := registrationClock(t, nil)
		l := newContact(ls, f.listen, f.dial)
		ctx := registrationCtx(t)
		paths, err := l.listenPaths()
		a.NoError(err)
		book := &paths.registrations
		t.Cleanup(func() { _ = paths.close(context.WithoutCancel(ctx)) })
		for range handleLimit {
			book.credits <- struct{}{}
		}
		_, err = l.startStanding(ctx, l.route, l.local.peers, l.check.verify)
		a.ErrorIs(err, errLimit)
		l.noRouteTraffic(t)
		<-book.credits
		s := standingStart(t, ctx, l, l.check.verify)
		synctest.Wait()
		a.Len(book.credits, handleLimit)
		d.start(t, ctx)
		synctest.Wait()
		a.ErrorIs(endStanding(t, s), errLimit)
		a.NoError(<-s.published.settled)
		a.EqualValues(1, standingCreates(l.pinned))
		a.Len(book.credits, handleLimit)
		a.Len(s.window, 1)
		s.stop()
		v := standingResult(t, ctx, s)
		a.Error(v.err)
		a.False(v.transport)
		a.Zero(v.chat)
		a.Len(book.credits, handleLimit-1)
		a.Empty(s.window)
		for range handleLimit - 1 {
			<-book.credits
		}
		a.Zero(l.check.calls.Load())
		for _, item := range []any{s, book, v, &pinStandingSeat{book: book}, &pinStandingRun{listener: s}} {
			a.Equal("[redacted]", fmt.Sprintf("%#v", item))
			a.Equal("[redacted]", slog.AnyValue(item).Resolve().String())
			b, err := json.Marshal(item)
			a.NoError(err)
			a.Equal("\"[redacted]\"", string(b))
		}
	})
}
