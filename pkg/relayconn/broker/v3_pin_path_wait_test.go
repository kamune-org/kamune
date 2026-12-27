//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/udppath"
)

func (l invitingV3) replaceGrant(t testing.TB, port engine.V3TestBrokers, role engine.V3TestBrokerRole) {
	t.Helper()
	a := require.New(t)
	service := otherDeploymentV3(t)
	alt := netip.MustParseAddrPort("198.51.100.2:3001")
	serveAsV3(t, socketV3(t, l.n, alt), service.Broker())
	goal := pinTargetV3(t, alt, role)
	question, err := port.Replace(t.Context(), goal, service.Identity())
	a.NoError(err)
	setup, err := port.Approve(question, service.Identity())
	a.NoError(err)
	pc := socketV3(t, l.n, netip.MustParseAddrPort("192.0.2.98:4512"))
	pinOpenV3(t, pinEndpointV3(t, pc, alt, role), setup)
}

func (q pinMatchSetV3) dispatch(ctx context.Context, paths *pinPathsV3, dial bool) error {
	if dial {
		s, err := q.d.dialPath(ctx, q.dh)
		if err == nil {
			_ = s.Close()
		}
		return err
	}
	slot, err := paths.admit(ctx, q.l, q.lh)
	slot.Retire()
	return err
}

func TestV3PinnedPathWriterWait(t *testing.T) {
	for _, side := range []string{"listen", "dial"} {
		for _, how := range []string{"cancel", "replace", "channel", "expiry", "caller deadline", "mapping"} {
			t.Run(side+"/"+how, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := require.New(t)
					l := runningListenerV3(t)
					paths := l.paths(t)
					q := l.matchInvitation(t, t.Context(), otherAddrV3)
					synctest.Wait()
					dial := side == "dial"
					p, h, b := q.l, q.lh, l.local.Brokers
					if dial {
						p, h, b = q.d, q.dh, q.remote.Brokers
					}
					e, o := p.driver.endpoint, p.owner
					var writes atomic.Int32
					l.n.SetFilter(func(_, _ netip.AddrPort, raw []byte) int {
						if len(raw) > 0 && raw[0] < 0x10 {
							writes.Add(1)
						}
						return 1
					})
					a.NoError(e.acquire(t.Context(), true, time.Time{}))
					if how == "expiry" {
						time.Sleep(9750 * time.Millisecond)
					}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					if how == "caller deadline" {
						var stop context.CancelFunc
						ctx, stop = context.WithTimeout(ctx, time.Millisecond)
						defer stop()
					}
					result := make(chan error, 1)
					go func() { result <- q.dispatch(ctx, paths, dial) }()
					synctest.Wait()
					a.Empty(result)
					o.c.mu.Lock()
					taken, waiting := o.results.launches, len(o.results.waiting)
					o.c.mu.Unlock()
					a.Equal(1, taken)
					a.Zero(waiting)
					a.ErrorIs(o.cancel(h), errV3Association)
					a.ErrorIs(q.dispatch(ctx, paths, dial), errV3Association)
					switch how {
					case "cancel":
						cancel()
					case "replace":
						l.replaceGrant(t, b, p.driver.role)
					case "channel":
						o.close()
					case "expiry":
						time.Sleep(250 * time.Millisecond)
					case "caller deadline":
						time.Sleep(time.Millisecond)
					case "mapping":
						o.c.mu.Lock()
						o.c.observed[5] ^= 1
						o.c.mu.Unlock()
						e.release()
					}
					synctest.Wait()
					select {
					case err := <-result:
						a.Error(err)
					default:
						t.Fatal("launch kept waiting on retired authority or time")
					}
					if how != "mapping" {
						e.release()
					}
					a.Zero(writes.Load())
					a.Zero(o.results.launches)
					a.Error(q.dispatch(t.Context(), paths, dial))
					if dial {
						<-e.done
						_, err := l.serviceID()
						a.NoError(err)
					} else {
						_, err := q.d.serviceID()
						a.NoError(err)
					}
				})
			})
		}
	}
}

func TestV3PinnedPathRejectedDestination(t *testing.T) {
	for _, side := range []string{"listen", "dial"} {
		for _, what := range []string{"role", "channel", "self", "self destination", "broker", "private", "port", "use", "instance", "constraints"} {
			t.Run(side+"/"+what, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := require.New(t)
					l := runningListenerV3(t)
					paths := l.paths(t)
					q := l.matchInvitation(t, t.Context(), otherAddrV3)
					synctest.Wait()
					dial := side == "dial"
					p, h := q.l, q.lh
					if dial {
						p, h = q.d, q.dh
					}
					o := p.owner
					o.c.mu.Lock()
					v := o.results.waiting[h]
					switch what {
					case "role":
						v.response.role = 0
					case "channel":
						v.channel[0] ^= 1
					case "self":
						v.response.self = serverAddrV3
					case "self destination":
						v.response.peer = v.response.self
					case "broker":
						v.response.peer = serverAddrV3
					case "private":
						v.response.peer = netip.MustParseAddrPort("100.64.0.1:32")
					case "port":
						v.response.peer = netip.AddrPortFrom(v.response.peer.Addr(), 0)
					case "use":
						v.use = v3Reuse
					case "instance":
						v.response.instance = v3Instance{}
					case "constraints":
						v.delivery.inviter.present = !v.delivery.inviter.present
					}
					o.results.waiting[h] = v
					o.c.mu.Unlock()
					var packets atomic.Int32
					l.n.SetFilter(func(_, _ netip.AddrPort, b []byte) int {
						if len(b) > 0 && b[0] < 0x10 {
							packets.Add(1)
						}
						return 1
					})
					a.Error(q.dispatch(t.Context(), paths, dial))
					a.Error(q.dispatch(t.Context(), paths, dial))
					a.Zero(packets.Load())
					a.Empty(o.results.waiting)
					if dial {
						<-q.d.driver.endpoint.done
					}
				})
			})
		}
	}
}

func TestV3PinnedPathAdmissionLoss(t *testing.T) {
	for _, what := range []string{"caller", "abandon", "grant", "channel", "all init", "all accept"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				l := runningListenerV3(t)
				paths := l.paths(t)
				q := l.matchInvitation(t, t.Context(), otherAddrV3)
				synctest.Wait()
				var kicks, hellos, inits, accepts atomic.Int32
				l.n.SetFilter(func(_, _ netip.AddrPort, b []byte) int {
					switch b[0] {
					case 0:
						kicks.Add(1)
					case 1:
						hellos.Add(1)
					case 3:
						inits.Add(1)
						if what == "all init" {
							return 0
						}
					case 4:
						accepts.Add(1)
						if what == "all accept" {
							return 0
						}
					}
					return 1
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				slot, err := paths.admit(ctx, q.l, q.lh)
				a.NoError(err)
				defer slot.Retire()
				switch what {
				case "caller":
					cancel()
				case "abandon":
					slot.Retire()
				case "grant":
					l.grant.Close()
				case "channel":
					l.owner.close()
				}
				_, err = q.d.dialPath(t.Context(), q.dh)
				a.ErrorIs(err, udppath.ErrPunchExhausted)
				a.Error(q.dispatch(t.Context(), paths, true))
				a.Error(q.dispatch(t.Context(), paths, false))
				a.EqualValues(1, kicks.Load())
				if what == "all init" || what == "all accept" {
					a.EqualValues(1, hellos.Load())
					a.EqualValues(3, inits.Load())
				} else {
					a.EqualValues(5, hellos.Load())
					a.Zero(inits.Load())
				}
				if what == "all accept" {
					a.EqualValues(3, accepts.Load())
				} else {
					a.Zero(accepts.Load())
				}
				<-q.d.driver.endpoint.done
				a.Zero(l.service.counts().waiting)
			})
		})
	}
}

func TestV3PinnedPathHandoff(t *testing.T) {
	for _, what := range []string{"caller", "channel", "replacement", "deadline", "socket"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				l := runningListenerV3(t)
				paths := l.paths(t)
				q := l.matchInvitation(t, t.Context(), otherAddrV3)
				slot, err := paths.admit(t.Context(), q.l, q.lh)
				a.NoError(err)
				defer slot.Retire()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				attempt, err := q.d.launch(ctx, q.dh, v3Dial)
				a.NoError(err)
				defer attempt.done()
				handoff, err := attempt.establish(ctx)
				a.NoError(err)
				_, err = attempt.establish(ctx)
				a.ErrorIs(err, errV3Association)
				copyOf := handoff
				switch what {
				case "caller":
					cancel()
				case "channel":
					q.d.owner.close()
				case "replacement":
					l.replaceGrant(t, q.remote.Brokers, q.d.driver.role)
				case "deadline":
					time.Sleep(time.Until(attempt.v.until))
				case "socket":
					a.NoError(q.d.driver.endpoint.Close())
				}
				stream, err := handoff.open()
				a.Error(err)
				a.Zero(stream)
				a.Nil(handoff.socket.pending.Load())
				_, err = copyOf.open()
				a.ErrorIs(err, errV3Association)
				<-q.d.driver.endpoint.done
				_, err = l.serviceID()
				a.NoError(err)
			})
		})
	}
}

func TestV3PinnedPathSharedIP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		paths := l.paths(t)
		var kicks, cookies atomic.Int32
		l.n.SetFilter(func(_, _ netip.AddrPort, b []byte) int {
			switch b[0] {
			case 0:
				kicks.Add(1)
			case 2:
				cookies.Add(1)
			}
			return 1
		})
		var set [5]pinMatchSetV3
		var slots [4]udppath.BrokerSlot
		for i := range set {
			m := l.matchInvitation(t, t.Context(), netip.AddrPortFrom(otherAddrV3.Addr(), uint16(2200+i)))
			set[i] = m
			slot, err := paths.admit(t.Context(), l.pinnedV3, m.lh)
			if i == 4 {
				a.ErrorIs(err, udppath.ErrBrokerFull)
				break
			}
			a.NoError(err)
			slots[i] = slot
		}
		a.EqualValues(4, kicks.Load())
		// The advertised port matches exactly. There is still no unique
		// registration behind the IP. No COOKIE may be issued.
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		_, err := set[0].d.dialPath(ctx, set[0].dh)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Zero(cookies.Load())
		for _, slot := range slots[:3] {
			slot.Retire()
		}
		defer slots[3].Retire()
		a.Error(set[4].dispatch(t.Context(), paths, false))
		a.EqualValues(4, kicks.Load())
		q := set[3]
		attempt, err := q.d.launch(t.Context(), q.dh, v3Dial)
		a.NoError(err)
		defer attempt.done()
		ready, err := attempt.establish(t.Context())
		a.NoError(err)
		a.EqualValues(1, cookies.Load())
		q.d.grant.Close()
		_, err = ready.open()
		a.Error(err)
		<-q.d.driver.endpoint.done
	})
}

// A taken result waiting for dispatch still occupies its original
// slot. No extra queue is available behind a busy writer.
func TestV3PinnedLaunchBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		q := l.matchInvitation(t, t.Context(), otherAddrV3)
		func() {
			attempt, err := q.l.launch(t.Context(), q.lh, v3Listen)
			a.NoError(err)
			defer attempt.done()
			for i := 1; i < v3HandleLimit; i++ {
				l.offer(t, time.Minute)
			}
			extra, err := l.invite(t.Context(), uint64(time.Now().Unix()+120))
			a.ErrorIs(err, errV3Limit)
			a.Nil(extra)
			a.EqualValues(v3HandleLimit, l.owner.ids.create)
			a.Len(l.owner.live, v3HandleLimit-1)
		}()
		// The client's launch slot has been returned. The broker
		// independently retains the committed result for delivery.
		denied, err := l.invite(t.Context(), uint64(time.Now().Unix()+120))
		a.NoError(err)
		synctest.Wait()
		a.ErrorIs(<-denied.settled, errV3Denied)
		a.EqualValues(v3Quota, statusV3(t, l.owner, denied).end.reason)
		a.Equal(1, l.service.counts().matches)
		time.Sleep(v3MatchWait + 2*time.Second)
		synctest.Wait()
		a.Zero(l.service.counts().matches)
		l.offer(t, time.Minute)
		a.Len(l.owner.live, v3HandleLimit)
	})
}
