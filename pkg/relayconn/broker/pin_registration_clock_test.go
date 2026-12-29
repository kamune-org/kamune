//go:build kamune_v3_integration

package broker

import (
	"context"
	"crypto/rand"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Start the controlled clock at a confirmed pair. Avoid real KCP
// timers here. The exchange tests obtain the same state from a verified
// chat, pairing authorizations and two mutual confirmations.
func registrationClock(t testing.TB, early chan error) (pairFixture, *registrationSide, *registrationSide) {
	t.Helper()
	f := pairingFixture(t, true)
	l, d := fixtureRegistration(t, f, f.dial, f.listen, false, early)
	return f, l, d
}

// Synthetic pairing inputs for clock and trust tests. Keep each
// endpoint's independently pinned contact as the selection constraint.
func fixtureRegistration(t testing.TB, f pairFixture, listenerPin, dialerPin chatLocal, disagree bool, early chan error) (*registrationSide, *registrationSide) {
	t.Helper()
	a := require.New(t)
	var generation peerstate.Generation
	var root peerstate.Root
	_, err := rand.Read(generation[:])
	a.NoError(err)
	_, err = rand.Read(root[:])
	a.NoError(err)
	defer clear(root[:])
	for i, s := range []struct{ local, other chatLocal }{{f.listen, listenerPin}, {f.dial, dialerPin}} {
		if i == 1 && disagree {
			_, err = rand.Read(generation[:])
			a.NoError(err)
		}
		owner := s.local.store
		pin, err := owner.Pins.Snapshot(t.Context())
		a.NoError(err)
		pin, err = owner.Pins.Commit(t.Context(), pin, s.other.id)
		a.NoError(err)
		a.NoError(owner.Ledger.Apply(&pin, func(book *peerstate.Ledger) error {
			r := &peerstate.Relationship{}
			r.PairID = peerstate.PairID{Local: book.Local, Remote: pin.Identity, Version: peerstate.Version}
			if err := r.Install(r.PairRevision, peerstate.Generation{}, generation, root[:]); err != nil {
				return err
			}
			book.Peers[pin.Identity] = r
			return nil
		}))
	}
	goal := pinTarget(t, f.l.service.local, engine.V3Dial)
	pc := &earlyReply{PacketConn: testSocket(t, f.l.n, otherAddr), release: early}
	driver := pinEndpoint(t, pc, f.l.service.local, goal.Role)
	d := pinOpen(t, driver, pinBegin(t, f.dial.store.Brokers, goal, f.l.service.signer.Identity()))
	a.NoError(d.automate())
	for _, o := range []*clientOwner{f.l.owner, d.owner} {
		o.c.mu.Lock()
		o.renewal, o.loss = 0, 0
		o.c.mu.Unlock()
	}
	return &registrationSide{pinned: f.l.pinned, route: f.l.routeFor(t, f.listen, listenerPin)},
		&registrationSide{pinned: d, route: d.routeFor(t, f.dial, dialerPin)}
}

func registrationCtx(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func (s *registrationSide) task(t testing.TB) *task {
	t.Helper()
	synctest.Wait()
	s.owner.c.mu.Lock()
	defer s.owner.c.mu.Unlock()
	w := s.owner.live[s.h.create]
	require.New(t).NotNil(w)
	return w
}

func (s *registrationSide) snapshot(t testing.TB) registration {
	t.Helper()
	w := s.task(t)
	s.owner.c.mu.Lock()
	defer s.owner.c.mu.Unlock()
	return *w.change.reg
}

func (s *registrationSide) sentCount() uint64 {
	s.owner.c.mu.Lock()
	defer s.owner.c.mu.Unlock()
	return s.owner.c.tx.records
}

func (s *registrationSide) released(t testing.TB) {
	t.Helper()
	synctest.Wait()
	a := require.New(t)
	s.owner.c.mu.Lock()
	defer s.owner.c.mu.Unlock()
	a.Empty(s.run.watches)
	a.Nil(s.h.pair.authority)
	a.Nil(s.h.pair.watch)
	a.Nil(s.h.pair.handle)
	a.Empty(s.owner.results.waiting)
	a.Zero(s.owner.results.launches)
	a.Nil(s.owner.live[s.h.create])
}

func TestPinnedRegistrationRenewal(t *testing.T) {
	for _, what := range []string{"listener", "dialer"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, l, d := registrationClock(t, nil)
				ctx := registrationCtx(t)
				s, interval, wait := l, 30*time.Second, 90*time.Second
				if what == "dialer" {
					s, interval, wait = d, 5*time.Second, 30*time.Second
				}
				start := time.Now()
				s.start(t, ctx)
				a.NoError(s.await(ctx, s.h, true))
				reg := s.snapshot(t)
				a.Equal(start.Add(wait), reg.wait)
				a.Equal(start.Add(interval), reg.renew)
				a.True(reg.assoc.register.rid == (routingID{}) && reg.assoc.current.rid == (routingID{}))
				time.Sleep(interval - time.Nanosecond)
				synctest.Wait()
				a.EqualValues(1, s.sentCount())
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				a.EqualValues(2, s.sentCount())
				reg = s.snapshot(t)
				a.Equal(opRefresh, reg.assoc.current.kind)
				a.EqualValues(2, reg.assoc.current.number)
				if s == l {
					a.Equal(start.Add(120*time.Second), reg.wait)
					a.Equal(start.Add(time.Minute), reg.renew)
					s.route.Close()
					a.True(status(t, s.owner, s.h).canceled)
					a.NoError(<-s.h.settled)
					state := status(t, s.owner, s.h)
					a.Equal(opWithdrawn, state.end.response)
					a.Zero(f.l.service.counts().waiting)
					a.EqualValues(3, s.sentCount())
				} else {
					a.Equal(start.Add(wait), reg.wait)
					time.Sleep(wait - interval - time.Nanosecond)
					synctest.Wait()
					a.EqualValues(6, s.sentCount())
					a.Equal(start.Add(wait), s.snapshot(t).wait)
					a.False(status(t, s.owner, s.h).end.complete)
					time.Sleep(time.Nanosecond)
					a.ErrorIs(<-s.h.settled, errUncertain)
					a.EqualValues(6, s.sentCount())
				}
				s.released(t)
			})
		})
	}
}

func TestPinnedRegistrationLiveLoss(t *testing.T) {
	for _, what := range []string{"disable", "cancel", "deadline", "revoke", "shutdown", "channel", "replacement"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, l, _ := registrationClock(t, nil)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				l.start(t, ctx)
				a.NoError(l.await(ctx, l.h, true))
				h, err := l.invite(t.Context(), uint64(time.Now().Unix()+120))
				a.NoError(err)
				a.NoError(l.await(ctx, h, true))
				a.Equal(2, f.l.service.counts().waiting)
				switch what {
				case "disable":
					l.route.Close()
				case "cancel":
					cancel()
				case "deadline":
					time.Sleep(time.Second - time.Nanosecond)
					a.False(status(t, l.owner, l.h).canceled)
					time.Sleep(time.Nanosecond)
				case "revoke":
					a.NoError(f.listen.store.Ledger.Apply(nil, func(book *peerstate.Ledger) error {
						return book.Revoke(book.Peers[f.dial.id].PairRevision)
					}))
				case "shutdown":
					a.NoError(f.listen.peers.Close())
				case "channel":
					l.grant.Close()
				case "replacement":
					f.l.replaceGrant(t, f.listen.store.Brokers, engine.V3Listen)
				}
				synctest.Wait()
				s := status(t, l.owner, l.h)
				a.False(s.available)
				a.Zero(s.lease)
				if what == "channel" || what == "replacement" {
					a.ErrorIs(<-l.h.settled, errUncertain)
					a.ErrorIs(<-h.settled, errUncertain)
					<-l.done
					a.Nil(l.owner.c.keys)
					a.EqualValues(2, l.sentCount())
				} else {
					a.True(s.canceled)
					a.NoError(<-l.h.settled)
					a.Equal(opWithdrawn, s.end.response)
					a.Equal(1, f.l.service.counts().waiting)
					_, _, err = l.share(h)
					a.NoError(err)
					a.NoError(l.owner.cancel(h))
					a.NoError(<-h.settled)
					a.Zero(f.l.service.counts().waiting)
				}
				l.released(t)
			})
		})
	}
}

func TestPinnedRegistrationPendingLoss(t *testing.T) {
	for _, what := range []string{"register", "renewal", "withdrawal"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, l, _ := registrationClock(t, nil)
				ctx := registrationCtx(t)
				if what != "register" {
					l.start(t, ctx)
					a.NoError(l.await(ctx, l.h, true))
				}
				f.l.n.SetFilter(func(from, to netip.AddrPort, wire []byte) int {
					if from == serverAddr && to == clientAddr {
						return 0
					}
					return 1
				})
				switch what {
				case "register":
					l.start(t, ctx)
				case "renewal":
					time.Sleep(30 * time.Second)
				}
				reg := l.task(t).change.reg
				if what != "withdrawal" {
					a.False(l.snapshot(t).sent.IsZero())
				}
				sends := l.sentCount()
				l.route.Close()
				a.True(status(t, l.owner, l.h).canceled)
				synctest.Wait()
				if what == "withdrawal" {
					a.Equal(opWithdraw, l.snapshot(t).assoc.current.kind)
					a.Equal(sends+1, l.sentCount())
					a.Zero(f.l.service.counts().waiting)
					time.Sleep(time.Minute)
					sends += 1 + maxRetries
				} else {
					a.Equal(1, f.l.service.counts().waiting)
					time.Sleep(time.Second)
				}
				a.ErrorIs(<-l.h.settled, errUncertain)
				l.released(t)
				a.Equal(sends, l.sentCount())
				a.True(reg.assoc.register.rid == (routingID{}) && reg.assoc.current.rid == (routingID{}))
				_, err := l.route.Order(ctx)
				a.ErrorIs(err, peer.ErrRouting)
			})
		})
	}
}
