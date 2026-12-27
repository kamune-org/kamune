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
func TestV3PinnedStandingWindow(t *testing.T) {
	for _, what := range []string{"read", "disable", "channel", "global"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, ls, _ := registrationClockV3(t, nil)
				l := newContactV3(ls, f.listen, f.dial)
				ctx := registrationCtxV3(t)
				var kicks atomic.Int32
				f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
					if from == l.channel.Local && to != f.l.service.local && len(b) == 1 && b[0] == 0 {
						kicks.Add(1)
					}
					return 1
				})
				s := standingStartV3(t, ctx, l, l.check.verify)
				synctest.Wait()
				for i := range standingWindowV3 {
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
				a.EqualValues(standingWindowV3, standingCreatesV3(l.pinnedV3))
				a.Zero(f.l.service.counts().waiting)
				a.Len(s.results, standingWindowV3)
				a.Len(s.total, standingWindowV3)
				a.Zero(l.check.calls.Load())
				_, err := l.registerRoute(ctx, routeOrderV3(t, l.route))
				a.ErrorIs(err, errV3Flight)
				read := func() {
					v := standingResultV3(t, ctx, s)
					a.Error(v.err)
					a.False(v.transport)
					a.Zero(v.chat)
				}
				left := standingWindowV3
				switch what {
				case "read":
					read()
					left--
					synctest.Wait()
					a.EqualValues(standingWindowV3+1, standingCreatesV3(l.pinnedV3))
					a.Equal(1, f.l.service.counts().waiting)
					a.Len(s.window, standingWindowV3)
					s.stop()
					a.ErrorIs(endStandingV3(t, s), context.Canceled)
				case "disable":
					l.route.Close()
					a.ErrorIs(endStandingV3(t, s), peer.ErrRouting)
				case "channel":
					l.close()
					a.ErrorIs(endStandingV3(t, s), errV3Closed)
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
					a.Len(s.total, v3HandleLimit)
					a.EqualValues(standingWindowV3+1, standingCreatesV3(l.pinnedV3))
					s.stop()
					a.ErrorIs(endStandingV3(t, s), context.Canceled)
					for range v3HandleLimit - standingWindowV3 {
						<-s.total
					}
				}
				if left == standingWindowV3 {
					a.True(s.published.end.complete)
					a.EqualValues(v3Matched, s.published.end.response)
					a.EqualValues(standingWindowV3, standingCreatesV3(l.pinnedV3))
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
				a.EqualValues(standingWindowV3, kicks.Load())
			})
		})
	}
}

func TestV3PinnedStandingCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, ls, d := registrationClockV3(t, nil)
		l := newContactV3(ls, f.listen, f.dial)
		ctx := registrationCtxV3(t)
		paths, err := l.listenPaths()
		a.NoError(err)
		book := &paths.registrations
		t.Cleanup(func() { _ = paths.close(context.WithoutCancel(ctx)) })
		for range v3HandleLimit {
			book.credits <- struct{}{}
		}
		_, err = l.startStanding(ctx, l.route, l.local.peers, l.check.verify)
		a.ErrorIs(err, errV3Limit)
		l.noRouteTraffic(t)
		<-book.credits
		s := standingStartV3(t, ctx, l, l.check.verify)
		synctest.Wait()
		a.Len(book.credits, v3HandleLimit)
		d.start(t, ctx)
		synctest.Wait()
		a.ErrorIs(endStandingV3(t, s), errV3Limit)
		a.NoError(<-s.published.settled)
		a.EqualValues(1, standingCreatesV3(l.pinnedV3))
		a.Len(book.credits, v3HandleLimit)
		a.Len(s.window, 1)
		s.stop()
		v := standingResultV3(t, ctx, s)
		a.Error(v.err)
		a.False(v.transport)
		a.Zero(v.chat)
		a.Len(book.credits, v3HandleLimit-1)
		a.Empty(s.window)
		for range v3HandleLimit - 1 {
			<-book.credits
		}
		a.Zero(l.check.calls.Load())
		for _, item := range []any{s, book, v, &pinStandingSeatV3{book: book}, &pinStandingRunV3{listener: s}} {
			a.Equal("[redacted]", fmt.Sprintf("%#v", item))
			a.Equal("[redacted]", slog.AnyValue(item).Resolve().String())
			b, err := json.Marshal(item)
			a.NoError(err)
			a.Equal("\"[redacted]\"", string(b))
		}
	})
}
