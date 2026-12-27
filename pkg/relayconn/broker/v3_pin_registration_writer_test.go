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
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestV3PinnedRegistrationWriterWait(t *testing.T) {
	for _, what := range []string{"cancel", "revoke", "disable", "deadline", "shutdown", "deployment", "records", "bytes", "capacity"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, l, _ := registrationClockV3(t, nil)
				o, e := l.owner, l.driver.endpoint
				a.NoError(e.acquire(t.Context(), true, time.Time{}))
				ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
				defer cancel()
				q, err := l.route.Order(ctx)
				a.NoError(err)
				sent := make(chan error, 1)
				go func() { _, err := l.registerRoute(t.Context(), q); sent <- err }()
				synctest.Wait()
				a.Empty(sent)
				a.Len(l.run.watches, 1)
				_, err = l.invite(t.Context(), uint64(time.Now().Unix()+120))
				a.ErrorIs(err, errV3Flight)
				var want error
				switch what {
				case "cancel":
					cancel()
				case "disable":
					l.route.Close()
				case "shutdown":
					a.NoError(f.listen.peers.Close())
				case "revoke":
					a.NoError(f.listen.store.Ledger.Apply(nil, func(book *peerstate.Ledger) error {
						return book.Revoke(book.Peers[f.dial.id].PairRevision)
					}))
				case "deadline":
					time.Sleep(time.Millisecond)
				case "deployment":
					f.l.replaceGrant(t, f.listen.store.Brokers, engine.V3TestListen)
				case "records":
					want = errV3Exhausted
					o.c.mu.Lock()
					o.c.tx.records = o.c.limits.records - 1
					o.c.mu.Unlock()
				case "bytes":
					want = errV3Exhausted
					o.c.mu.Lock()
					o.c.rx.bytes = o.c.limits.bytes - 70
					o.c.mu.Unlock()
				case "capacity":
					want = errV3Limit
					o.c.mu.Lock()
					o.results.launches = v3HandleLimit
					o.c.mu.Unlock()
				}
				synctest.Wait()
				if want == nil {
					a.Len(sent, 1)
				} else {
					a.Empty(sent)
				}
				e.release()
				err = <-sent
				a.Error(err)
				a.NotErrorIs(err, errV3Uncertain)
				if what == "disable" {
					a.ErrorIs(err, peer.ErrRouting)
				}
				if want != nil {
					a.ErrorIs(err, want)
				}
				synctest.Wait()
				a.Empty(l.run.watches)
				a.Zero(f.l.service.counts().waiting)
				o.c.mu.Lock()
				defer o.c.mu.Unlock()
				o.results.launches = 0
				a.Zero(o.ids)
				a.Zero(o.c.tx.bytes)
				a.False(l.entering)
				a.Nil(l.preparing)
				a.Equal(o.c.start, o.c.active)
			})
		})
	}
}

// Invalidate between the protected record count and the commitment
// of its request. The wire must stay local and the sequence is spent.
func TestV3PinnedRegistrationSealing(t *testing.T) {
	for _, what := range []string{"register", "retry", "refresh"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, l, _ := registrationClockV3(t, nil)
				ctx := registrationCtxV3(t)
				var writes atomic.Int32
				f.l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
					if from == clientAddrV3 && to == serverAddrV3 {
						writes.Add(1)
					}
					if what == "retry" && to == clientAddrV3 {
						return 0
					}
					return 1
				})
				if what != "register" {
					l.start(t, ctx)
					synctest.Wait()
				}
				c := l.owner.c
				c.mu.Lock()
				before := c.active
				after := c.tx.records + 1
				c.clock = &clockV3{source: func() time.Time {
					if c.tx.records == after {
						l.route.Close()
					}
					return time.Now()
				}}
				c.mu.Unlock()
				switch what {
				case "register":
					time.Sleep(time.Millisecond)
					h, err := l.registerRoute(ctx, routeOrderV3(t, l.route))
					a.Nil(h)
					a.ErrorIs(err, peer.ErrRouting)
				case "retry":
					time.Sleep(250 * time.Millisecond)
					a.ErrorIs(<-l.h.settled, errV3Uncertain)
				case "refresh":
					time.Sleep(30 * time.Second)
					a.NoError(<-l.h.settled)
					s := statusV3(t, l.owner, l.h)
					a.True(s.canceled)
					a.Equal(v3Withdrawn, s.end.response)
					a.Zero(f.l.service.counts().waiting)
				}
				synctest.Wait()
				c.mu.Lock()
				defer c.mu.Unlock()
				a.Equal(c.tx.records-1, uint64(writes.Load()))
				if what == "refresh" {
					a.Equal(after+1, c.tx.records)
				} else {
					a.Equal(after, c.tx.records)
					a.Equal(before, c.active)
				}
				a.Empty(l.run.watches)
				a.Empty(l.owner.live)
				a.NotNil(c.keys)
			})
		})
	}
}
