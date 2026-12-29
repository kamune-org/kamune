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

func TestPinnedStandingRefusals(t *testing.T) {
	a := require.New(t)
	state := handleState{end: terminalResult{
		complete: true, request: opRegister, response: opRefused, cause: errDenied,
	}}
	for reason := range 256 {
		state.end.reason = byte(reason)
		want := reason == 3 || reason == 4 || reason == 6 || reason == 7
		a.Equal(want, retryStanding(state, refusalRetries-1))
		a.False(retryStanding(state, refusalRetries))
	}
	state.end.reason = busy
	for _, change := range []func(*handleState){
		func(s *handleState) { s.end.request = opRefresh },
		func(s *handleState) { s.end.request = opWithdraw },
		func(s *handleState) { s.end.response = opMatched },
		func(s *handleState) { s.end.complete = false },
		func(s *handleState) { s.end.cause = errUncertain },
		func(s *handleState) { s.end.cause = errors.Join(errUncertain, errDenied) },
		func(s *handleState) { s.end.cause = errOperation },
		func(s *handleState) { s.end.cause = nil },
		func(s *handleState) { s.canceled = true },
		func(s *handleState) { s.expired = true },
		func(s *handleState) { s.available = true },
	} {
		bad := state
		change(&bad)
		a.False(retryStanding(bad, 0))
	}
}

func standingCreates(p *pinned) uint64 {
	p.owner.c.mu.Lock()
	defer p.owner.c.mu.Unlock()
	return p.owner.ids.create
}

func standingStart(t testing.TB, ctx context.Context, l *newSide, verify peer.V3BrokerVerifier) *pinStanding {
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

func endStanding(t testing.TB, s *pinStanding) error {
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

func TestPinnedStandingBackoff(t *testing.T) {
	for _, what := range []string{"available", "cap", "stop", "deadline", "disable", "suspend", "channel", "owner", "contended", "deadline contended"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, l, _ := registrationClock(t, nil)
				l.start(t, registrationCtx(t))
				synctest.Wait()
				original := l.snapshot(t)
				p := f.l.openRoute(t, f.listen, engine.V3Listen, "192.0.2.45:7222")
				p.owner.c.mu.Lock()
				p.owner.loss = 0
				p.owner.c.mu.Unlock()
				choice := p.routeFor(t, f.listen, f.dial)
				other := newContact(&registrationSide{pinned: p, route: choice}, f.listen, f.dial)
				limit := time.Minute
				if what == "deadline" {
					limit = 250 * time.Millisecond
				}
				if what == "deadline contended" {
					limit = time.Second
				}
				ctx, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()
				s := standingStart(t, ctx, other, other.check.verify)
				synctest.Wait()
				a.EqualValues(1, other.sentCount())
				a.Len(s.window, 1)
				a.Equal(1, f.l.service.counts().waiting)
				// A distinct local selection for the same route cannot
				// steal the next attempt between the refused Register and retry.
				duplicate := p.routeFor(t, f.listen, f.dial)
				_, err := p.registerRoute(ctx, routeOrder(t, duplicate))
				a.ErrorIs(err, errFlight)
				time.Sleep(250*time.Millisecond - time.Nanosecond)
				synctest.Wait()
				a.EqualValues(1, standingCreates(p))
				var want error
				count := uint64(1)
				switch what {
				case "available", "contended", "deadline contended":
					l.route.Close()
					synctest.Wait()
					a.NoError(<-l.h.settled)
					var held *pinRoutePrep
					if what != "available" {
						held, err = p.reserveRoute()
						a.NoError(err)
						defer held.finish()
					}
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					if held != nil {
						a.EqualValues(1, standingCreates(p))
						if what == "deadline contended" {
							time.Sleep(750 * time.Millisecond)
							want = context.DeadlineExceeded
							break
						}
						held.finish()
						synctest.Wait()
					}
					a.EqualValues(2, standingCreates(p))
					a.Equal(1, f.l.service.counts().waiting)
					s.stop()
					a.ErrorIs(endStanding(t, s), context.Canceled)
					a.NoError(<-s.published.settled)
					a.Zero(f.l.service.counts().waiting)
					a.EqualValues(3, other.sentCount())
					return
				case "cap":
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					for i := 1; i < refusalRetries; i++ {
						a.EqualValues(i+1, standingCreates(p))
						time.Sleep(retryDelay(uint8(i), 0))
						synctest.Wait()
					}
					want = errDenied
					count += refusalRetries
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
					want = errClosed
				}
				a.ErrorIs(endStanding(t, s), want)
				a.ErrorIs(<-s.published.settled, errDenied)
				a.Equal(busy, s.published.end.reason)
				time.Sleep(4 * time.Second)
				synctest.Wait()
				a.Equal(count, standingCreates(p))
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

func TestPinnedStandingUncertain(t *testing.T) {
	for _, what := range []string{"initial", "refresh", "withdraw", "stop pending"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, l, _ := registrationClock(t, nil)
				left := newContact(l, f.listen, f.dial)
				drop := func(from, to netip.AddrPort, _ []byte) int {
					if from == serverAddr && to == l.channel.Local {
						return 0
					}
					return 1
				}
				if what == "initial" || what == "stop pending" {
					f.l.n.SetFilter(drop)
				}
				s := standingStart(t, registrationCtx(t), left, left.check.verify)
				synctest.Wait()
				a.Equal(1, f.l.service.counts().waiting)
				f.l.n.SetFilter(drop)
				switch what {
				case "initial":
					time.Sleep(matchWait)
					a.ErrorIs(endStanding(t, s), errUncertain)
				case "refresh":
					time.Sleep(time.Minute)
					synctest.Wait()
					a.EqualValues(1, standingCreates(l.pinned))
					select {
					case <-s.done:
						t.Fatal("lost outstanding delivery window")
					default:
					}
					time.Sleep(matchWait)
					a.ErrorIs(endStanding(t, s), errUncertain)
				default:
					s.stop()
					a.ErrorIs(endStanding(t, s), context.Canceled)
					time.Sleep(time.Minute)
				}
				a.ErrorIs(<-s.published.settled, errUncertain)
				time.Sleep(5 * time.Second)
				a.EqualValues(1, standingCreates(l.pinned))
				a.Empty(s.window)
				a.Empty(s.total)
				a.Zero(left.check.calls.Load())
			})
		})
	}
}
