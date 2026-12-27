//go:build kamune_v3_integration

package broker

import (
	"context"
	"io"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Admit a protected reply to the new channel while the first write is
// returning. Only an independently successful publication can dispatch
// this match, including when the old stop races that publication.
func TestV3PinnedRestorePublication(t *testing.T) {
	for _, what := range []string{"success", "stop", "cancel batch", "disable", "write error", "competing copies"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, _, _ := registrationClockV3(t, nil)
				ctx := registrationCtxV3(t)
				pc := &standingWriteV3{PacketConn: socketV3(t, f.l.n, netip.MustParseAddrPort("192.0.2.94:7474")), release: make(chan error, 1)}
				defer close(pc.release)
				goal := pinTargetV3(t, serverAddrV3, engine.V3TestListen)
				goal.Automatic = true
				driver := pinEndpointV3(t, pc, serverAddrV3, goal.Role)
				p := pinOpenV3(t, driver, pinBeginV3(t, f.listen.store.Brokers, goal, attest.PublicIdentity{}))
				a.NoError(p.automate())
				l := p.pairedContact(t, f.listen, f.dial)
				old := standingStartV3(t, ctx, l, l.check.verify)
				synctest.Wait()
				loss, err := p.signalLoss()
				a.NoError(err)
				<-p.done
				f.resetBroker(t)
				d := f.freshDial(t, "192.0.2.80:7475")
				d.start(t, ctx)
				a.NoError(d.await(ctx, d.h, true))
				count := watchRestoreV3(f, l, false)
				batch, cancel := context.WithCancel(ctx)
				defer cancel()
				type result struct {
					p   *pinnedV3
					r   []pinRestoredV3
					err error
				}
				done := make(chan result, 2)
				start := func(copy pinLossV3) {
					live, results, err := copy.restore(batch, old)
					done <- result{live, results, err}
				}
				go start(loss)
				if what == "competing copies" {
					go start(loss)
					v := <-done
					a.ErrorIs(v.err, errV3Association)
					a.Nil(v.p)
				}
				synctest.Wait()
				time.Sleep(300 * time.Millisecond)
				synctest.Wait()
				a.Empty(done)
				a.Equal(int32(1), count.probe.Load())
				a.Equal(int32(1), count.register.Load())
				a.NoError(d.await(ctx, d.h, false))
				a.Zero(f.l.service.counts().waiting)
				driver.mu.Lock()
				fresh := driver.active
				driver.mu.Unlock()
				a.NotNil(fresh)
				o := fresh.owner
				o.c.mu.Lock()
				var hidden *v3Handle
				for h := range o.results.waiting {
					hidden = h
				}
				waiting := hidden != nil && !hidden.report.published
				o.c.mu.Unlock()
				a.True(waiting)
				_, err = fresh.launchPair(ctx, hidden, v3Listen)
				a.ErrorIs(err, errV3Association)
				var failure error
				switch what {
				case "stop":
					old.stop()
				case "disable":
					l.route.Close()
				case "cancel batch":
					cancel()
				case "write error":
					failure = io.ErrClosedPipe
				}
				pc.release <- failure
				res := <-done
				synctest.Wait()
				a.Len(res.r, 1)
				a.ErrorIs(<-old.published.settled, errV3Uncertain)
				a.Zero(l.check.calls.Load())
				if what == "success" || what == "competing copies" {
					a.NoError(res.err)
					a.Same(fresh, res.p)
					s := res.r[0].listener
					a.NotNil(s)
					trackRestoreV3(t, fresh, s)
					old.stop()
					cancel()
					synctest.Wait()
					a.EqualValues(2, standingCreatesV3(fresh))
					a.Equal(1, f.l.service.counts().waiting)
					a.Len(s.window, 2)
					s.stop()
					a.ErrorIs(endStandingV3(t, s), context.Canceled)
					a.NoError(<-s.published.settled)
					v := standingResultV3(t, ctx, s)
					a.Error(v.err)
					a.False(v.transport)
					a.Empty(s.total)
				} else {
					a.ErrorIs(res.err, errV3Uncertain)
					a.ErrorIs(res.r[0].err, errV3Uncertain)
					a.Nil(res.r[0].listener)
					a.Nil(res.p)
					a.EqualValues(1, standingCreatesV3(fresh))
					a.Nil(driver.active)
					a.Empty(old.total)
				}
				a.Zero(f.l.service.counts().waiting)
			})
		})
	}
}

// Pause deterministically after sealing and before the UDP call. No
// asynchronous wake is needed to suppress the packet in this window.
func TestV3PinnedRestorePostSeal(t *testing.T) {
	for _, what := range []string{"old stop", "batch canceled", "batch deadline"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				_, _, p := pinListenerV3(t)
				control := &pinStandingControlV3{stopped: make(chan struct{})}
				batch, cancel := context.WithCancel(t.Context())
				defer cancel()
				end := time.Now().Add(time.Millisecond)
				req := p.synthetic(t, listenerV3(1), time.Time{})
				work := pinWorkV3{register: &req, transfer: &pinStandingTransferV3{
					from: control, canceled: batch.Done(), until: end,
				}}
				until, err := work.cutoff(p.owner, time.Now().Add(time.Second))
				a.NoError(err)
				a.Equal(end, until)
				w, err := p.driver.endpoint.reserveBroker(t.Context(), until)
				a.NoError(err)
				h, packet, _, err := work.seal(p.owner, w)
				a.NoError(err)
				a.NotEmpty(packet.wire)
				defer clear(packet.wire)
				want := context.Canceled
				switch what {
				case "old stop":
					control.stop()
				case "batch canceled":
					cancel()
				case "batch deadline":
					time.Sleep(time.Millisecond)
					want = context.DeadlineExceeded
				}
				err = work.write(w, packet.wire)
				w.release()
				a.ErrorIs(err, want)
				a.False(w.sent)
				a.ErrorIs(p.sent(t.Context(), h, w.until, err, work.transfer), errV3Uncertain)
				a.ErrorIs(<-h.settled, errV3Uncertain)
				a.Empty(p.owner.live)
			})
		})
	}
}
