//go:build kamune_v3_integration

package broker

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/pkg/attest"
)

func TestPinnedStandingEligibility(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, ls, ds := registrationClock(t, nil)
		l, d := newContact(ls, f.listen, f.dial), newContact(ds, f.dial, f.listen)
		ctx := registrationCtx(t)
		dead, cancel := context.WithCancel(ctx)
		cancel()
		for _, tc := range []struct {
			s      *newSide
			ctx    context.Context
			owner  peer.V3BrokerPeers
			verify peer.V3BrokerVerifier
			want   error
		}{
			{l, t.Context(), l.local.peers, l.check.verify, peer.ErrState},
			{l, dead, l.local.peers, l.check.verify, context.Canceled},
			{l, ctx, l.local.peers, nil, errAssociation},
			{l, ctx, d.local.peers, l.check.verify, peer.ErrAssociation},
			{d, ctx, d.local.peers, d.check.verify, errAssociation},
		} {
			s, err := tc.s.startStanding(tc.ctx, tc.s.route, tc.owner, tc.verify)
			a.Nil(s)
			a.ErrorIs(err, tc.want)
			tc.s.noRouteTraffic(t)
		}
		other := f.l.openRoute(t, f.listen, engine.V3Listen, "192.0.2.95:7461")
		foreign := other.routeFor(t, f.listen, f.dial)
		_, mismatch := l.startStanding(ctx, foreign, l.local.peers, l.check.verify)
		a.ErrorIs(mismatch, engine.ErrV3Grant)
		l.noRouteTraffic(t)
		a.Nil(other.driver.paths)
		a.Nil(l.driver.paths)
		a.Zero(f.l.service.counts().waiting)
		l.route.Close()
		_, err := l.startStanding(ctx, l.route, l.local.peers, l.check.verify)
		a.ErrorIs(err, peer.ErrRouting)
		l.noRouteTraffic(t)
	})
}

func TestPinnedStandingClaim(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, ls, d := registrationClock(t, nil)
		l := newContact(ls, f.listen, f.dial)
		ctx := registrationCtx(t)
		alias := l.routeFor(t, f.listen, f.dial)
		busy := func() {
			for _, q := range []peer.V3BrokerRoute{alias, l.route} {
				n := l.sentCount()
				s, err := l.startStanding(ctx, q, l.local.peers, l.check.verify)
				a.ErrorIs(err, errFlight)
				a.Nil(s)
				a.Equal(n, l.sentCount())
			}
		}
		l.start(t, ctx)
		synctest.Wait()
		busy()
		d.start(t, ctx)
		synctest.Wait()
		a.NoError(l.await(ctx, l.h, false))
		busy()
		a.True(status(t, l.owner, l.h).available)
		a.NoError(l.owner.cancel(l.h))
		s := standingStart(t, ctx, l, l.check.verify)
		synctest.Wait()
		busy()
		for _, q := range []peer.V3BrokerRoute{alias, l.route} {
			h, err := l.registerRoute(ctx, routeOrder(t, q))
			a.ErrorIs(err, errFlight)
			a.Nil(h)
		}
		a.EqualValues(2, standingCreates(l.pinned))
		a.Len(s.total, 1)
		s.stop()
		a.ErrorIs(endStanding(t, s), context.Canceled)
		a.NoError(<-s.published.settled)
		a.Empty(s.total)
		// The original choice and independent selection remain usable.
		h, err := l.registerRoute(ctx, routeOrder(t, alias))
		a.NoError(err)
		synctest.Wait()
		a.EqualValues(3, h.create)
		a.NoError(l.await(ctx, h, true))
		a.NoError(l.owner.cancel(h))
		a.NoError(<-h.settled)
		a.Zero(f.l.service.counts().waiting)
	})
}

func TestPinnedStandingDispatch(t *testing.T) {
	for _, what := range []string{"success", "timeout", "stop", "disable", "deadline", "service", "channel"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, ls, d := registrationClock(t, nil)
				l := newContact(ls, f.listen, f.dial)
				choice := l.routeFor(t, f.listen, f.dial)
				ctx := registrationCtx(t)
				caller := ctx
				if what == "deadline" {
					var cancel context.CancelFunc
					caller, cancel = context.WithTimeout(ctx, time.Millisecond)
					defer cancel()
				}
				var kicks atomic.Int32
				f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
					if from == l.channel.Local && to == d.channel.Local && len(b) == 1 && b[0] == 0 {
						kicks.Add(1)
					}
					return 1
				})
				s := standingStart(t, caller, l, l.check.verify)
				synctest.Wait()
				h := standingLease(t, ctx, l, 1)
				e := l.driver.endpoint
				a.NoError(e.acquire(t.Context(), true, time.Time{}))
				held := true
				defer func() {
					if held {
						e.release()
					}
				}()
				d.start(t, ctx)
				synctest.Wait()
				a.NoError(<-h.settled)
				launches := func() int {
					l.owner.c.mu.Lock()
					defer l.owner.c.mu.Unlock()
					return l.owner.results.launches
				}
				a.Equal(1, launches())
				a.Zero(kicks.Load())
				a.Zero(f.l.service.counts().waiting)
				a.EqualValues(1, standingCreates(l.pinned))
				a.Len(s.window, 1)
				_, err := l.launchPair(ctx, h, roleListen)
				a.ErrorIs(err, errAssociation)
				_, err = l.registerRoute(ctx, routeOrder(t, choice))
				a.ErrorIs(err, errFlight)
				switch what {
				case "stop":
					s.stop()
				case "disable":
					l.route.Close()
				case "deadline":
					time.Sleep(time.Millisecond)
				case "service":
					f.l.replaceGrant(t, l.local.store.Brokers, l.driver.role)
				case "channel":
					l.owner.close()
				case "timeout":
					time.Sleep(time.Second)
				}
				synctest.Wait()
				if what != "success" {
					a.Zero(launches())
				}
				held = false
				e.release()
				synctest.Wait()
				if what == "success" || what == "timeout" {
					a.EqualValues(2, standingCreates(l.pinned))
					a.Equal(1, f.l.service.counts().waiting)
					s.stop()
					a.ErrorIs(endStanding(t, s), context.Canceled)
					a.NoError(<-s.published.settled)
				} else {
					a.Error(endStanding(t, s))
					a.EqualValues(1, standingCreates(l.pinned))
				}
				if what == "success" {
					a.Equal(int32(1), kicks.Load())
				} else {
					a.Zero(kicks.Load())
				}
				v := standingResult(t, ctx, s)
				a.False(v.transport)
				a.Error(v.err)
				a.Zero(v.chat)
				a.Zero(launches())
				a.Empty(s.total)
				a.Zero(l.check.calls.Load())
				a.Zero(f.l.service.counts().waiting)
			})
		})
	}
}

// Let the broker accept the second Register before the local write
// returns. Neither an early lease nor the first match can establish
// that the second request completed successfully for its caller.
type standingWrite struct {
	net.PacketConn
	release chan error
	count   int
}

func (pc *standingWrite) WriteTo(b []byte, to net.Addr) (int, error) {
	n, err := pc.PacketConn.WriteTo(b, to)
	if err == nil && len(b) == recordOverhead+59 && b[5] == kindRecord {
		pc.count++
		if pc.count == 2 {
			if err = <-pc.release; err != nil {
				return 0, err
			}
		}
	}
	return n, err
}

func TestPinnedStandingUnpublished(t *testing.T) {
	for _, what := range []string{"write fault", "canceled"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, _, d := registrationClock(t, nil)
				ctx := registrationCtx(t)
				local := netip.MustParseAddrPort("192.0.2.96:7462")
				pc := &standingWrite{PacketConn: testSocket(t, f.l.n, local), release: make(chan error, 1)}
				defer close(pc.release)
				goal := pinTarget(t, serverAddr, engine.V3Listen)
				goal.Automatic = true
				driver := pinEndpoint(t, pc, serverAddr, goal.Role)
				p := pinOpen(t, driver, pinBegin(t, f.listen.store.Brokers, goal, attest.PublicIdentity{}))
				a.NoError(p.automate())
				l := p.pairedContact(t, f.listen, f.dial)
				s := standingStart(t, ctx, l, l.check.verify)
				synctest.Wait()
				h := standingLease(t, ctx, l, 1)
				d.start(t, ctx)
				synctest.Wait()
				a.EqualValues(2, standingCreates(p))
				a.Equal(1, f.l.service.counts().waiting)
				a.Equal(2, pc.count)
				var fault error
				if what == "canceled" {
					s.stop()
				} else {
					fault = io.ErrClosedPipe
				}
				pc.release <- fault
				err := endStanding(t, s)
				a.ErrorIs(err, errUncertain)
				if fault != nil {
					a.ErrorIs(err, fault)
				} else {
					a.ErrorIs(err, context.Canceled)
				}
				a.Equal(h.create, s.published.create)
				a.True(s.published.settled == h.settled)
				a.NoError(<-s.published.settled)
				a.EqualValues(opMatched, s.published.end.response)
				s.stop()
				v := standingResult(t, ctx, s)
				a.Error(v.err)
				a.False(v.transport)
				_, err = s.next(ctx)
				a.ErrorIs(err, errUncertain)
				time.Sleep(time.Second)
				synctest.Wait()
				a.Zero(f.l.service.counts().waiting)
				a.EqualValues(2, standingCreates(p))
				a.Empty(s.total)
			})
		})
	}
}
