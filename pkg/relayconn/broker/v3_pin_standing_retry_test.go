//go:build kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestV3PinnedStandingRefusals(t *testing.T) {
	a := require.New(t)
	state := v3HandleState{end: v3Terminal{
		complete: true, request: v3Register, response: v3Refused, cause: errV3Denied,
	}}
	for reason := range 256 {
		state.end.reason = byte(reason)
		want := reason == 3 || reason == 4 || reason == 6 || reason == 7
		a.Equal(want, retryStandingV3(state, v3RefusalRetries-1))
		a.False(retryStandingV3(state, v3RefusalRetries))
	}
	state.end.reason = v3Busy
	for _, change := range []func(*v3HandleState){
		func(s *v3HandleState) { s.end.request = v3Refresh },
		func(s *v3HandleState) { s.end.request = v3Withdraw },
		func(s *v3HandleState) { s.end.response = v3Matched },
		func(s *v3HandleState) { s.end.complete = false },
		func(s *v3HandleState) { s.end.cause = errV3Uncertain },
		func(s *v3HandleState) { s.end.cause = errors.Join(errV3Uncertain, errV3Denied) },
		func(s *v3HandleState) { s.end.cause = errV3Operation },
		func(s *v3HandleState) { s.end.cause = nil },
		func(s *v3HandleState) { s.canceled = true },
		func(s *v3HandleState) { s.expired = true },
		func(s *v3HandleState) { s.available = true },
	} {
		bad := state
		change(&bad)
		a.False(retryStandingV3(bad, 0))
	}
}

func standingCreatesV3(p *pinnedV3) uint64 {
	p.owner.c.mu.Lock()
	defer p.owner.c.mu.Unlock()
	return p.owner.ids.create
}

func standingStartV3(t testing.TB, ctx context.Context, l *newSideV3, verify peer.V3TestBrokerVerifier) *pinStandingV3 {
	t.Helper()
	s, err := l.startStanding(ctx, l.route, l.local.peers, verify)
	require.New(t).NoError(err)
	t.Cleanup(func() {
		s.stop()
		for {
			result, err := s.next(context.WithoutCancel(ctx))
			if err != nil {
				break
			}
			result.chat.Interrupt()
		}
		_ = l.driver.paths.close(context.WithoutCancel(ctx))
	})
	return s
}

func endStandingV3(t testing.TB, s *pinStandingV3) error {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-s.done:
		return s.err
	case <-timer.C:
		t.Fatal("standing listener did not stop")
		return nil
	}
}

func TestV3PinnedStandingBackoff(t *testing.T) {
	for _, what := range []string{"available", "cap", "stop", "deadline", "disable", "suspend", "channel", "owner", "contended", "deadline contended"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, l, _ := registrationClockV3(t, nil)
				l.start(t, registrationCtxV3(t))
				synctest.Wait()
				original := l.snapshot(t)
				p := f.l.openRoute(t, f.listen, engine.V3TestListen, "192.0.2.45:7222")
				p.owner.c.mu.Lock()
				p.owner.loss = 0
				p.owner.c.mu.Unlock()
				choice := p.routeFor(t, f.listen, f.dial)
				other := newContactV3(&registrationSideV3{pinnedV3: p, route: choice}, f.listen, f.dial)
				limit := time.Minute
				if what == "deadline" {
					limit = 250 * time.Millisecond
				}
				if what == "deadline contended" {
					limit = time.Second
				}
				ctx, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()
				s := standingStartV3(t, ctx, other, other.check.verify)
				synctest.Wait()
				a.EqualValues(1, other.sentCount())
				a.Len(s.window, 1)
				a.Equal(1, f.l.service.counts().waiting)
				// A distinct local selection for the same route cannot
				// steal the next attempt between the refused Register and retry.
				duplicate := p.routeFor(t, f.listen, f.dial)
				_, err := p.registerRoute(ctx, routeOrderV3(t, duplicate))
				a.ErrorIs(err, errV3Flight)
				time.Sleep(250*time.Millisecond - time.Nanosecond)
				synctest.Wait()
				a.EqualValues(1, standingCreatesV3(p))
				var want error
				count := uint64(1)
				switch what {
				case "available", "contended", "deadline contended":
					l.route.Close()
					synctest.Wait()
					a.NoError(<-l.h.settled)
					var held *pinRoutePrepV3
					if what != "available" {
						held, err = p.reserveRoute()
						a.NoError(err)
						defer held.finish()
					}
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					if held != nil {
						a.EqualValues(1, standingCreatesV3(p))
						if what == "deadline contended" {
							time.Sleep(750 * time.Millisecond)
							want = context.DeadlineExceeded
							break
						}
						held.finish()
						synctest.Wait()
					}
					a.EqualValues(2, standingCreatesV3(p))
					a.Equal(1, f.l.service.counts().waiting)
					s.stop()
					a.ErrorIs(endStandingV3(t, s), context.Canceled)
					a.NoError(<-s.published.settled)
					a.Zero(f.l.service.counts().waiting)
					a.EqualValues(3, other.sentCount())
					return
				case "cap":
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					for i := 1; i < v3RefusalRetries; i++ {
						a.EqualValues(i+1, standingCreatesV3(p))
						time.Sleep(retryDelayV3(uint8(i), 0))
						synctest.Wait()
					}
					want = errV3Denied
					count += v3RefusalRetries
				case "stop":
					s.stop()
					want = context.Canceled
				case "deadline":
					time.Sleep(time.Nanosecond)
					want = context.DeadlineExceeded
				case "disable":
					choice.Close()
					want = peer.ErrRouting
				case "suspend":
					a.NoError(f.listen.store.Ledger.Apply(nil, func(book *peerstate.Ledger) error {
						r := book.Peers[f.dial.id]
						c, err := r.Arm(r.PairRevision)
						if err != nil {
							return err
						}
						_, _, err = r.Compare(c, peerstate.Generation{}, false)
						return err
					}))
					want = peerstate.ErrStale
				case "owner":
					a.NoError(f.listen.peers.Close())
					want = peer.ErrOwnerUnavailable
				case "channel":
					p.close()
					want = errV3Closed
				}
				a.ErrorIs(endStandingV3(t, s), want)
				a.ErrorIs(<-s.published.settled, errV3Denied)
				a.Equal(v3Busy, s.published.end.reason)
				time.Sleep(4 * time.Second)
				synctest.Wait()
				a.Equal(count, standingCreatesV3(p))
				a.Empty(s.results)
				a.Empty(s.window)
				a.Empty(s.total)
				a.Zero(other.check.calls.Load())
				if what != "suspend" && what != "owner" && what != "deadline contended" {
					a.Equal(original.lease, l.snapshot(t).lease)
					a.Equal(1, f.l.service.counts().waiting)
				}
			})
		})
	}
}

func TestV3PinnedStandingUncertain(t *testing.T) {
	for _, what := range []string{"initial", "refresh", "withdraw", "stop pending"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, l, _ := registrationClockV3(t, nil)
				left := newContactV3(l, f.listen, f.dial)
				drop := func(from, to netip.AddrPort, _ []byte) int {
					if from == serverAddrV3 && to == l.channel.Local {
						return 0
					}
					return 1
				}
				if what == "initial" || what == "stop pending" {
					f.l.n.SetFilter(drop)
				}
				s := standingStartV3(t, registrationCtxV3(t), left, left.check.verify)
				synctest.Wait()
				a.Equal(1, f.l.service.counts().waiting)
				f.l.n.SetFilter(drop)
				switch what {
				case "initial":
					time.Sleep(v3MatchWait)
					a.ErrorIs(endStandingV3(t, s), errV3Uncertain)
				case "refresh":
					time.Sleep(time.Minute)
					synctest.Wait()
					a.EqualValues(1, standingCreatesV3(l.pinnedV3))
					select {
					case <-s.done:
						t.Fatal("lost outstanding delivery window")
					default:
					}
					time.Sleep(v3MatchWait)
					a.ErrorIs(endStandingV3(t, s), errV3Uncertain)
				default:
					s.stop()
					a.ErrorIs(endStandingV3(t, s), context.Canceled)
					time.Sleep(time.Minute)
				}
				a.ErrorIs(<-s.published.settled, errV3Uncertain)
				time.Sleep(5 * time.Second)
				a.EqualValues(1, standingCreatesV3(l.pinnedV3))
				a.Empty(s.window)
				a.Empty(s.total)
				a.Zero(left.check.calls.Load())
			})
		})
	}
}
