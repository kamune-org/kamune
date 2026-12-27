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

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

type restoreCountV3 struct {
	probe, register, other atomic.Int32
}

func watchRestoreV3(f pairFixtureV3, l *newSideV3, block bool) *restoreCountV3 {
	n := &restoreCountV3{}
	f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
		if from == l.channel.Local && to == serverAddrV3 {
			switch {
			case len(b) > 5 && b[5] == v3Probe:
				n.probe.Add(1)
			case len(b) == 105 && b[5] == v3Record:
				n.register.Add(1)
			default:
				n.other.Add(1)
			}
		}
		if block && to == l.channel.Local && from == serverAddrV3 {
			return 0
		}
		return 1
	})
	return n
}

func TestV3PinnedRestorePolicy(t *testing.T) {
	for _, what := range []string{"disable", "stop", "caller", "batch", "owner", "deadline", "pair", "service", "policy", "socket", "setup", "failed setup", "dial", "already retired", "foreign", "empty", "many", "full", "wrong proof"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, ls, d := registrationClockV3(t, nil)
				l := newContactV3(ls, f.listen, f.dial)
				ctx := registrationCtxV3(t)
				caller, stop := context.WithTimeout(ctx, time.Second)
				defer stop()
				s := standingStartV3(t, caller, l, l.check.verify)
				synctest.Wait()
				if what == "dial" {
					_, err := d.signalLoss()
					a.ErrorIs(err, errV3Association)
					d.noRouteTraffic(t)
					a.Equal(1, f.l.service.counts().waiting)
					return
				}
				if what == "already retired" {
					l.close()
					_, err := l.signalLoss()
					a.Error(err)
					return
				}
				loss, err := l.signalLoss()
				a.NoError(err)
				<-l.done
				a.ErrorIs(endStandingV3(t, s), errV3Uncertain)
				selected := []*pinStandingV3{s}
				batch, cancel := context.WithCancel(ctx)
				defer cancel()
				var want error
				switch what {
				case "disable":
					l.route.Close()
					want = peer.ErrRouting
				case "stop":
					s.stop()
					want = context.Canceled
				case "caller":
					stop()
					want = context.Canceled
				case "batch":
					cancel()
					want = context.Canceled
				case "deadline":
					time.Sleep(time.Second)
					want = context.DeadlineExceeded
				case "owner":
					a.NoError(l.local.peers.Close())
					want = peer.ErrOwnerUnavailable
				case "pair":
					a.NoError(l.local.store.Ledger.Apply(nil, func(b *peerstate.Ledger) error {
						return b.Revoke(b.Peers[f.dial.id].PairRevision)
					}))
					want = peerstate.ErrStale
				case "service":
					f.l.replaceGrant(t, l.local.store.Brokers, engine.V3TestListen)
					want = engine.ErrV3ServiceTrust
				case "policy":
					l.driver.policy.private = !l.driver.policy.private
					want = errV3Trust
				case "socket":
					a.NoError(l.driver.paths.close(ctx))
					want = errV3Closed
				case "setup", "failed setup":
					goal := pinTargetV3(t, serverAddrV3, engine.V3TestListen)
					goal.Automatic = true
					pending := pinBeginV3(t, l.local.store.Brokers, goal, attest.PublicIdentity{})
					if what == "setup" {
						pinOpenV3(t, l.driver, pending).close()
					} else {
						pending.Cancel()
						_, _, err = l.driver.connect(ctx, pending)
						a.Error(err)
					}
					want = errV3Closed
				case "foreign":
					selected = []*pinStandingV3{{control: &pinStandingControlV3{}}}
					want = errV3Association
				case "empty":
					selected = nil
					want = errV3Association
				case "many":
					selected = make([]*pinStandingV3, v3HandleLimit+1)
					want = errV3Association
				case "full":
					for range v3HandleLimit {
						s.total <- struct{}{}
					}
					want = errV3Limit
				case "wrong proof":
					f.l.service.shutdown()
					f.l.service = serveAsV3(t, socketV3(t, f.l.n, serverAddrV3), otherDeploymentV3(t).Broker())
				}
				count := watchRestoreV3(f, l, false)
				p, results, err := loss.restore(batch, selected...)
				a.Error(err)
				if want != nil {
					a.ErrorIs(err, want)
				}
				a.NotErrorIs(err, engine.ErrV3ApprovalRequired)
				a.Nil(p)
				for _, r := range results {
					a.Nil(r.listener)
					a.Error(r.err)
				}
				_, _, err = loss.restore(ctx, s)
				a.ErrorIs(err, errV3Association)
				synctest.Wait()
				a.Zero(count.register.Load())
				if what == "full" {
					for range v3HandleLimit {
						<-s.total
					}
				}
				if what == "wrong proof" || what == "full" {
					a.Equal(int32(1), count.probe.Load())
				} else {
					a.Zero(count.probe.Load())
					a.Zero(count.other.Load())
				}
				a.Nil(l.driver.active)
				a.Nil(l.driver.starting)
				a.False(l.driver.busy)
				a.Zero(l.check.calls.Load())
				a.Empty(s.total)
				a.ErrorIs(<-s.published.settled, errV3Uncertain)
				for _, value := range []any{loss, loss.request, s.origin, s.control, pinRestoredV3{listener: s}} {
					a.Equal("[redacted]", fmt.Sprintf("%#v", value))
					a.Equal("[redacted]", slog.AnyValue(value).Resolve().String())
					raw, encErr := json.Marshal(value)
					a.NoError(encErr)
					a.Equal("\"[redacted]\"", string(raw))
				}
			})
		})
	}
}

func TestV3PinnedRestoreDuringSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, ls, _ := registrationClockV3(t, nil)
		l := newContactV3(ls, f.listen, f.dial)
		ctx := registrationCtxV3(t)
		s := standingStartV3(t, ctx, l, l.check.verify)
		synctest.Wait()
		loss, err := l.signalLoss()
		a.NoError(err)
		<-l.done
		f.resetBroker(t)
		count := watchRestoreV3(f, l, true)
		done := make(chan error, 1)
		go func() {
			_, _, err := loss.restore(ctx, s)
			done <- err
		}()
		synctest.Wait()
		a.Equal(int32(1), count.probe.Load())
		a.Empty(done)
		d := l.driver
		d.mu.Lock()
		d.policy.private = !d.policy.private
		d.mu.Unlock()
		now := watchRestoreV3(f, l, false)
		a.ErrorIs(<-done, errV3Trust)
		synctest.Wait()
		a.Positive(now.probe.Load())
		a.Zero(now.register.Load())
		a.Zero(f.l.service.counts().waiting)
		a.Nil(d.active)
		a.False(d.busy)
		a.Empty(s.total)
	})
}
