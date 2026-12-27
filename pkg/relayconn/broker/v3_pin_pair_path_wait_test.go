//go:build kamune_v3_integration

package broker

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/pkg/attest"
)

func (a *pinLaunchV3) finishPath() error {
	if a.v.response.role == v3Listen {
		s, err := a.acceptPair()
		if err == nil {
			_ = s.Close()
		}
		return err
	}
	s, err := a.dialPair()
	if err == nil {
		_ = s.Close()
	}
	return err
}

func TestV3PinnedPairedWriter(t *testing.T) {
	for _, side := range []string{"listener", "dialer"} {
		for _, what := range []string{"deadline", "cancel", "disable", "owner", "revoke", "service", "channel", "mapping", "punch"} {
			t.Run(side+"/"+what, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := require.New(t)
					f, l, d := registrationClockV3(t, nil)
					s, other, local, remote := l, d, f.listen, f.dial
					if side == "dialer" {
						s, other, local, remote = d, l, f.dial, f.listen
					}
					dl := time.Minute
					if what == "deadline" {
						dl = time.Millisecond
					}
					ctx, cancel := context.WithTimeout(t.Context(), dl)
					defer cancel()
					other.start(t, registrationCtxV3(t))
					s.start(t, ctx)
					synctest.Wait()
					e := s.driver.endpoint
					a.NoError(e.acquire(t.Context(), true, time.Time{}))
					if what == "punch" {
						time.Sleep(9750 * time.Millisecond)
					}
					var packets atomic.Int32
					f.l.n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
						if from == s.channel.Local && to == other.channel.Local {
							packets.Add(1)
						}
						return 1
					})
					// A separate launch context cannot replace the original.
					launch := s.takePair(t, registrationCtxV3(t))
					result := make(chan error, 1)
					go func() { result <- launch.finishPath() }()
					synctest.Wait()
					a.Empty(result)
					a.ErrorIs(launch.finishPath(), errV3Association)
					a.ErrorIs(s.owner.cancel(s.h), errV3Association)
					switch what {
					case "cancel":
						cancel()
					case "deadline":
						time.Sleep(time.Millisecond)
					case "disable":
						s.route.Close()
					case "owner":
						a.NoError(local.peers.Close())
					case "revoke":
						a.NoError(local.store.Ledger.Apply(nil, func(book *peerstate.Ledger) error {
							return book.Revoke(book.Peers[remote.id].PairRevision)
						}))
					case "service":
						f.l.replaceGrant(t, local.store.Brokers, s.driver.role)
					case "channel":
						s.owner.close()
					case "mapping":
						s.owner.c.mu.Lock()
						s.owner.c.observed[5] ^= 1
						s.owner.c.mu.Unlock()
						e.release()
					case "punch":
						time.Sleep(250 * time.Millisecond)
					}
					synctest.Wait()
					select {
					case err := <-result:
						a.Error(err)
					default:
						t.Fatal("registration loss left path work blocked")
					}
					if what != "mapping" {
						e.release()
					}
					s.released(t)
					a.Zero(packets.Load())
					a.True(statusV3(t, other.owner, other.h).available || what == "punch")
					if side == "dialer" {
						<-e.done
					}
				})
			})
		}
	}
}

func TestV3PinnedPairedEarlySuccessor(t *testing.T) {
	for _, what := range []string{"success", "write fault", "disable"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, _, d := registrationClockV3(t, nil)
				ctx := registrationCtxV3(t)
				server := f.l.service.local
				local := netip.MustParseAddrPort("192.0.2.54:7590")
				pc := &earlyReplyV3{PacketConn: socketV3(t, f.l.n, local)}
				goal := pinTargetV3(t, server, engine.V3TestListen)
				goal.Automatic = true
				driver := pinEndpointV3(t, pc, server, goal.Role)
				p := pinOpenV3(t, driver, pinBeginV3(t, f.listen.store.Brokers, goal, attest.PublicIdentity{}))
				a.NoError(p.automate())
				l := &registrationSideV3{pinnedV3: p, route: p.routeFor(t, f.listen, f.dial)}
				l.start(t, ctx)
				d.start(t, ctx)
				synctest.Wait()
				prev := l.takePair(t, ctx)
				installed := prev.listenPair()
				synctest.Wait()
				a.Empty(installed)
				next := f.freshDial(t, "198.51.100.56:7591")
				next.start(t, ctx)
				a.NoError(next.await(ctx, next.h, true))
				synctest.Wait()
				release := make(chan error, 1)
				defer close(release)
				a.NoError(driver.endpoint.acquire(ctx, true, time.Time{}))
				pc.release = release
				driver.endpoint.release()
				order, err := l.route.Order(ctx)
				a.NoError(err)
				result := make(chan error, 1)
				var sent *v3Handle
				go func() {
					var err error
					sent, err = l.registerRoute(ctx, order)
					result <- err
				}()
				synctest.Wait()
				a.Empty(result)
				select {
				case got := <-installed:
					a.ErrorIs(got.err, udppath.ErrBrokerMatch)
				default:
					t.Fatal("first admission outlived early successor delivery")
				}
				o := l.owner
				o.c.mu.Lock()
				var hidden *v3Handle
				for h := range o.results.waiting {
					hidden = h
				}
				o.c.mu.Unlock()
				a.NotNil(hidden)
				_, err = l.launchPair(ctx, hidden, v3Listen)
				a.ErrorIs(err, errV3Association)
				var fault error
				if what == "write fault" {
					fault = io.ErrClosedPipe
				}
				if what == "disable" {
					l.route.Close()
				}
				release <- fault
				err = <-result
				if what == "success" {
					a.NoError(err)
					a.Same(hidden, sent)
					a.True(statusV3(t, o, sent).available)
					a.NoError(o.cancel(sent))
				} else {
					a.ErrorIs(err, errV3Uncertain)
					a.Nil(sent)
				}
				l.h = hidden
				l.released(t)
				a.ErrorIs(prev.finishPath(), errV3Association)
			})
		})
	}
}

func TestV3PinnedPairedLostAccept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		f, l, d := registrationClockV3(t, nil)
		ctx := registrationCtxV3(t)
		l.start(t, ctx)
		d.start(t, ctx)
		synctest.Wait()
		var kicks, acks, inits atomic.Int32
		var original []byte
		var changed atomic.Bool
		f.l.n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			if from == clientAddrV3 && to == otherAddrV3 {
				if raw[0] == 0 {
					kicks.Add(1)
				}
				if raw[0] == 4 {
					acks.Add(1)
					return 0
				}
			}
			if from == otherAddrV3 && to == clientAddrV3 && raw[0] == 3 {
				if inits.Add(1) == 1 {
					original = bytes.Clone(raw)
				} else if !bytes.Equal(original, raw) {
					changed.Store(true)
				}
			}
			return 1
		})
		left := l.takePair(t, ctx)
		right := d.takePair(t, ctx)
		got := left.listenPair()
		synctest.Wait()
		a.Equal(int32(1), kicks.Load())
		start := time.Now()
		s, err := right.dialPair()
		a.ErrorIs(err, udppath.ErrPunchExhausted)
		a.Zero(s)
		a.LessOrEqual(time.Since(start), 10*time.Second)
		a.Error((<-got).err)
		a.Equal(int32(1), kicks.Load())
		a.Equal(inits.Load(), acks.Load())
		a.Greater(inits.Load(), int32(1))
		a.False(changed.Load())
		a.ErrorIs(left.finishPath(), errV3Association)
		a.ErrorIs(right.finishPath(), errV3Association)
		l.released(t)
		d.released(t)
		<-d.driver.endpoint.done
		_, err = l.serviceID()
		a.NoError(err)
	})
}

func (f pairFixtureV3) freshDial(t testing.TB, addr string) *registrationSideV3 {
	t.Helper()
	p := f.l.openRoute(t, f.dial, engine.V3TestDial, addr)
	return &registrationSideV3{pinnedV3: p, route: p.routeFor(t, f.dial, f.listen)}
}

func TestV3PinnedPairedSuccessor(t *testing.T) {
	for _, addr := range []string{"192.0.2.1:2003", "198.51.100.90:2511"} {
		for _, what := range []string{"accepted", "failure after delivery", "delayed predecessor", "canceled before match"} {
			t.Run(addr+"/"+what, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := require.New(t)
					f, l, d := registrationClockV3(t, nil)
					ctx := registrationCtxV3(t)
					l.start(t, ctx)
					synctest.Wait()
					before := l.sentCount()
					_, err := l.registerRoute(ctx, routeOrderV3(t, l.route))
					a.ErrorIs(err, udppath.ErrBrokerMatch)
					a.Equal(before+1, l.sentCount(), "a suppressed seal spends its sequence")
					a.Equal(1, f.l.service.counts().waiting)
					d.start(t, ctx)
					synctest.Wait()
					prev := l.takePair(t, ctx)
					next := f.freshDial(t, addr)
					var kicks atomic.Int32
					f.l.n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
						if from == clientAddrV3 && len(raw) == 1 && raw[0] == 0 {
							kicks.Add(1)
						}
						return 1
					})
					var prior <-chan pairedStreamV3
					var expected int32
					if what != "delayed predecessor" {
						prior = prev.listenPair()
						synctest.Wait()
						expected = 1
						a.Equal(expected, kicks.Load())
						a.Empty(prior)
					}
					live, cancel := context.WithCancel(ctx)
					defer cancel()
					l.start(t, live)
					a.NoError(l.await(ctx, l.h, true))
					synctest.Wait()
					if prior == nil {
						a.ErrorIs(prev.finishPath(), errV3Association)
						a.Zero(kicks.Load())
					} else {
						a.Empty(prior, "mere registration must not retire prior admission")
					}
					if what == "canceled before match" {
						cancel()
						a.NoError(<-l.h.settled)
						synctest.Wait()
						a.Empty(prior)
						prev.pair.retire()
						a.Error((<-prior).err)
						l.released(t)
						return
					}
					e := l.driver.endpoint
					a.NoError(e.acquire(ctx, true, time.Time{}))
					next.start(t, ctx)
					synctest.Wait()
					a.True(statusV3(t, l.owner, l.h).available)
					if prior != nil {
						select {
						case first := <-prior:
							a.ErrorIs(first.err, udppath.ErrBrokerMatch)
						default:
							t.Fatal("predecessor survived accepted match behind a blocked writer")
						}
					}
					a.Equal(expected, kicks.Load())
					second := l.takePair(t, ctx)
					got := second.listenPair()
					synctest.Wait()
					a.Empty(got)
					prev.pair.retire()
					if what == "failure after delivery" {
						cancel()
						synctest.Wait()
						a.Len(got, 1)
					}
					e.release()
					synctest.Wait()
					if what != "failure after delivery" {
						expected++
						a.Empty(got)
						second.pair.retire()
					}
					a.Error((<-got).err)
					a.Equal(expected, kicks.Load())
					l.released(t)
				})
			})
		}
	}
}
