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

type restoreCount struct {
	probe, register, other atomic.Int32
}

func watchRestore(f pairFixture, l *newSide, block bool) *restoreCount {
	n := &restoreCount{}
	f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
		if from == l.channel.Local && to == serverAddr {
			switch {
			case len(b) > 5 && b[5] == kindProbe:
				n.probe.Add(1)
			case len(b) == 105 && b[5] == kindRecord:
				n.register.Add(1)
			default:
				n.other.Add(1)
			}
		}
		if block && to == l.channel.Local && from == serverAddr {
			return 0
		}
		return 1
	})
	return n
}

func TestPinnedRestorePolicy(t *testing.T) {
	for _, what := range []string{"disable", "stop", "caller", "batch", "owner", "deadline", "pair", "service", "policy", "socket", "setup", "failed setup", "dial", "already retired", "foreign", "empty", "many", "full", "wrong proof"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, ls, d := registrationClock(t, nil)
				l := newContact(ls, f.listen, f.dial)
				ctx := registrationCtx(t)
				caller, stop := context.WithTimeout(ctx, time.Second)
				defer stop()
				s := standingStart(t, caller, l, l.check.verify)
				synctest.Wait()
				if what == "dial" {
					_, err := d.signalLoss()
					a.ErrorIs(err, errAssociation)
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
				a.ErrorIs(endStanding(t, s), errUncertain)
				selected := []*pinStanding{s}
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
					f.l.replaceGrant(t, l.local.store.Brokers, engine.V3Listen)
					want = engine.ErrV3ServiceTrust
				case "policy":
					l.driver.policy.private = !l.driver.policy.private
					want = errTrust
				case "socket":
					a.NoError(l.driver.paths.close(ctx))
					want = errClosed
				case "setup", "failed setup":
					goal := pinTarget(t, serverAddr, engine.V3Listen)
					goal.Automatic = true
					pending := pinBegin(t, l.local.store.Brokers, goal, attest.PublicIdentity{})
					if what == "setup" {
						pinOpen(t, l.driver, pending).close()
					} else {
						pending.Cancel()
						_, _, err = l.driver.connect(ctx, pending)
						a.Error(err)
					}
					want = errClosed
				case "foreign":
					selected = []*pinStanding{{control: &pinStandingControl{}}}
					want = errAssociation
				case "empty":
					selected = nil
					want = errAssociation
				case "many":
					selected = make([]*pinStanding, handleLimit+1)
					want = errAssociation
				case "full":
					for range handleLimit {
						s.total <- struct{}{}
					}
					want = errLimit
				case "wrong proof":
					f.l.service.shutdown()
					f.l.service = serveAs(t, testSocket(t, f.l.n, serverAddr), otherDeployment(t).Broker())
				}
				count := watchRestore(f, l, false)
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
				a.ErrorIs(err, errAssociation)
				synctest.Wait()
				a.Zero(count.register.Load())
				if what == "full" {
					for range handleLimit {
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
				a.ErrorIs(<-s.published.settled, errUncertain)
				for _, value := range []any{loss, loss.request, s.origin, s.control, pinRestored{listener: s}} {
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

func TestPinnedRestoreDuringSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, ls, _ := registrationClock(t, nil)
		l := newContact(ls, f.listen, f.dial)
		ctx := registrationCtx(t)
		s := standingStart(t, ctx, l, l.check.verify)
		synctest.Wait()
		loss, err := l.signalLoss()
		a.NoError(err)
		<-l.done
		f.resetBroker(t)
		count := watchRestore(f, l, true)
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
		now := watchRestore(f, l, false)
		a.ErrorIs(<-done, errTrust)
		synctest.Wait()
		a.Positive(now.probe.Load())
		a.Zero(now.register.Load())
		a.Zero(f.l.service.counts().waiting)
		a.Nil(d.active)
		a.False(d.busy)
		a.Empty(s.total)
	})
}
