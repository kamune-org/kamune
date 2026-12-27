//go:build kamune_v3_integration

package broker

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
)

// A real preflight on each independent fixed-contact store. Exercise
// only the cancellation barrier together. The fixture cannot select
// two different contacts from the same store.
func TestV3PinnedRestoreWatchers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx := registrationCtxV3(t)
		var items []pinRestoreItemV3
		for i := range 2 {
			f, ls, _ := registrationClockV3(t, nil)
			l := newContactV3(ls, f.listen, f.dial)
			s := standingStartV3(t, ctx, l, l.check.verify)
			synctest.Wait()
			loss, err := l.signalLoss()
			a.NoError(err)
			<-l.done
			it, err := loss.request.item(restoreBatchV3(ctx), s, i)
			a.NoError(err)
			items = append(items, it)
		}
		setup, finish := watchRestoresV3(ctx, items)
		defer finish()
		slices.Reverse(items)
		items[0].prior.stop()
		synctest.Wait()
		<-items[0].lost
		a.NoError(setup.Err())
		a.NoError(items[1].check())
		items[1].prior.origin.route.Close()
		synctest.Wait()
		<-items[1].lost
		a.ErrorIs(setup.Err(), context.Canceled)
	})
}

func TestV3PinnedRestoreWait(t *testing.T) {
	for _, phase := range []string{"setup", "ready", "writer"} {
		for _, what := range []string{"stop", "caller", "deadline", "batch", "disabled", "service", "owner", "socket"} {
			t.Run(phase+"/"+what, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := require.New(t)
					f, ls, _ := registrationClockV3(t, nil)
					l := newContactV3(ls, f.listen, f.dial)
					ctx := registrationCtxV3(t)
					limit := time.Minute
					if what == "deadline" {
						limit = 250 * time.Millisecond
						if phase == "writer" {
							limit = 350 * time.Millisecond
						}
					}
					caller, stop := context.WithTimeout(ctx, limit)
					defer stop()
					batch, cancel := context.WithCancel(ctx)
					defer cancel()
					s := standingStartV3(t, caller, l, l.check.verify)
					synctest.Wait()
					loss, err := l.signalLoss()
					a.NoError(err)
					<-l.done
					f.resetBroker(t)
					count := watchRestoreV3(f, l, phase == "setup")
					var fresh *pinnedV3
					var results []pinRestoredV3
					done := make(chan error, 1)
					go func() {
						p, r, err := loss.restore(batch, s)
						fresh, results = p, r
						done <- err
					}()
					synctest.Wait()
					a.Empty(done)
					a.Equal(int32(1), count.probe.Load())
					a.Zero(count.register.Load())
					e := l.driver.endpoint
					held := false
					defer func() {
						if held {
							e.release()
						}
					}()
					l.driver.mu.Lock()
					starting, active := l.driver.starting, l.driver.active
					l.driver.mu.Unlock()
					if phase == "setup" {
						a.NotNil(starting)
						a.Nil(active)
					} else {
						a.Nil(starting)
						a.NotNil(active)
					}
					if phase == "writer" {
						a.NoError(e.acquire(ctx, true, time.Time{}))
						held = true
						time.Sleep(300 * time.Millisecond)
						synctest.Wait()
						active.owner.c.mu.Lock()
						entering := active.entering
						active.owner.c.mu.Unlock()
						a.True(entering)
					}
					switch what {
					case "stop":
						s.stop()
					case "caller":
						stop()
					case "batch":
						cancel()
					case "deadline":
						end, _ := caller.Deadline()
						time.Sleep(time.Until(end))
					case "disabled":
						l.route.Close()
					case "service":
						f.l.replaceGrant(t, f.listen.store.Brokers, engine.V3TestListen)
					case "owner":
						a.NoError(f.listen.peers.Close())
					case "socket":
						a.NoError(l.driver.paths.close(ctx))
					}
					synctest.Wait()
					select {
					case err := <-done:
						a.Error(err)
					default:
						t.Fatal("failed to interrupt pending restoration")
					}
					if held {
						e.release()
						held = false
					}
					a.Nil(fresh)
					a.Len(results, 1)
					a.Error(results[0].err)
					a.Nil(results[0].listener)
					a.Nil(l.driver.starting)
					a.Nil(l.driver.active)
					a.False(l.driver.busy)
					a.EqualValues(1, standingCreatesV3(l.pinnedV3))
					a.Zero(count.register.Load())
					a.Zero(f.l.service.counts().waiting)
					a.Zero(l.check.calls.Load())
					a.Empty(s.window)
					a.Empty(s.total)
				})
			})
		}
	}
}
