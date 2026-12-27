package peer

import (
	"context"
	"math"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func sharedArrival(t testing.TB, route *listenerRevision) incoming {
	t.Helper()
	in := newArrival(t, "192.0.2.9:5000", true)
	in.shared = route
	return in
}

func TestAdmissionSharedSelection(t *testing.T) {
	a := require.New(t)
	f := newListenerFixture()
	f.now = time.Now
	pool := newAdmission(budgets{wait: 1, hello: 2, auth: 1, source: 4})
	first := admitted(t, pool, sharedArrival(t, f.route))
	retired := f.selection()
	f.retire(retired)
	for _, edit := range []func(*incoming){
		func(in *incoming) { in.oneTime = true },
		func(in *incoming) { in.cutoff = in.start.Add(time.Second) },
		func(in *incoming) { in.shared = &listenerRevision{} },
		func(in *incoming) { in.shared = retired },
	} {
		in := sharedArrival(t, f.route)
		edit(&in)
		denied, err := pool.enter(t.Context(), in)
		a.Nil(denied)
		a.ErrorIs(err, ErrRouting)
		a.NoError(first.live(waiting))
	}
	_, err := first.admitHello([]byte{0})
	a.Error(err)
	a.Empty(f.hellos)
	f.retire(f.route)
	_, err = first.admitHello(recorded(t).input(t, "client_hello"))
	a.ErrorIs(err, ErrRouting)
	a.True(first.handoff.IsZero())
	a.NoError(first.release(false))
	checkDrained(t, pool)
}

func TestAdmissionSharedStamp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		raw := recorded(t).input(t, "client_hello")
		pool := newAdmission(initialBudgets())
		for _, delta := range []time.Duration{-waitBudget - 1, -1, 0, 1} {
			f := newListenerFixture()
			s := admitted(t, pool, sharedArrival(t, f.route))
			// The second sample models waiting for the table lock.
			// Even when the first sample succeeds, equality loses.
			f.at = s.deadline.Add(delta)
			_, err := s.admitHello(raw)
			if delta < 0 && delta >= -waitBudget {
				a.NoError(err)
				a.Equal(f.at, s.handoff)
				a.Equal(f.at, s.provisional.at)
				a.Equal(f.at.Add(helloBudget), s.deadline)
				a.Len(f.hellos, 1)
			} else {
				a.ErrorIs(err, context.DeadlineExceeded)
				a.Nil(s.provisional)
				a.True(s.handoff.IsZero())
			}
			a.NoError(s.release(false))
			a.Empty(f.hellos)
			a.Empty(f.route.unknown)
			checkDrained(t, pool)
		}
	})
}

func TestAdmissionSharedReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b := budgets{wait: 2, hello: 1, auth: 1, source: 5}
		table := newSharedWaits(b)
		route := table.selection()
		pool := newAdmission(b)
		raw := recorded(t).input(t, "client_hello")
		auth := admitted(t, pool, sharedArrival(t, route))
		_, err := auth.admitHello(raw)
		a.NoError(err)
		_, err = auth.admitProof()
		a.NoError(err)
		w, err := table.open(route, listenerID(1), time.Now().Add(time.Second))
		a.NoError(err)
		old := admitted(t, pool, sharedArrival(t, route))
		_, err = old.admitHello(raw)
		a.NoError(err)
		a.Len(table.hellos, table.capacity)
		next := admitted(t, pool, sharedArrival(t, route))
		done := asyncSend(func() error { _, err := next.admitHello(raw); return err })
		synctest.Wait()
		a.ErrorIs(old.live(helloStage), ErrEvicted)
		a.NoError(next.live(helloStage))
		a.Same(next.provisional, route.unknown[1])
		a.NotContains(table.hellos, old.provisional)
		a.Len(table.hellos, table.capacity)
		select {
		case <-done:
			t.Fatal("evicted driver still holds the worker")
		default:
		}
		time.Sleep(time.Second)
		table.expire(w)
		waitOutcome(t, w, 0)
		// Release the old driver long after its eviction. Its
		// cleanup cannot remove the successor's timely handoff.
		a.ErrorIs(old.release(false), ErrEvicted)
		a.NoError(<-done)
		a.Equal(w.at, next.handoff)
		a.NoError(auth.release(false))
		waitOutcome(t, w, 0)
		a.NoError(next.release(false))
		waitOutcome(t, w, waitInterrupted)
		a.Empty(table.hellos)
		a.Empty(route.unknown)
		checkDrained(t, pool)
	})
}

func TestAdmissionSharedTransferNeedsResolution(t *testing.T) {
	for _, committed := range []bool{false, true} {
		a := require.New(t)
		pool := newAdmission(initialBudgets())
		table := newSharedWaits(initialBudgets())
		route := table.selection()
		w, err := table.open(route, listenerID(1), time.Now().Add(stableBudget))
		a.NoError(err)
		in := sharedArrival(t, route)
		t.Cleanup(func() { _ = in.wire.Close() })
		s := admitted(t, pool, in)
		_, err = s.admitHello(recorded(t).input(t, "client_hello"))
		a.NoError(err)
		_, err = s.admitProof()
		a.NoError(err)
		a.NoError(s.approved())
		_, m := table.bind(route, s.provisional, listenerRequest(w.id))
		a.Equal(sharedMatched, m)
		pool.mu.Lock()
		s.confirmed = true
		pool.mu.Unlock()
		if committed {
			a.True(table.finish(w, s.provisional, searchCommitted))
			a.NoError(s.release(true))
			waitOutcome(t, w, waitAttached)
		} else {
			a.ErrorIs(s.release(true), ErrState)
			waitOutcome(t, w, waitStopped)
		}
		a.Empty(table.hellos)
		checkDrained(t, pool)
	}
}

func TestAdmissionSharedRefusedReplacementKeepsIncumbent(t *testing.T) {
	for _, reason := range []string{"separate admission", "different table", "retired", "sequence exhausted", "deadline"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				b := budgets{wait: 2, hello: 1, source: 4}
				table := newSharedWaits(b)
				route := table.selection()
				pool := newAdmission(b)
				raw := recorded(t).input(t, "client_hello")
				var other *admission
				var foreign *slot
				var oldRoute *listenerRevision
				if reason == "separate admission" || reason == "different table" {
					other = newAdmission(b)
					foreign = admitted(t, other, sharedArrival(t, route))
					_, err := foreign.admitHello(raw)
					a.NoError(err)
					if reason == "different table" {
						oldRoute = newSharedWaits(b).selection()
					}
				}
				old := admitted(t, pool, sharedArrival(t, oldRoute))
				_, err := old.admitHello(raw)
				a.NoError(err)
				next := admitted(t, pool, sharedArrival(t, route))
				want := ErrAdmission
				switch reason {
				case "retired":
					table.retire(route)
					want = ErrRouting
				case "sequence exhausted":
					table.sequence = math.MaxUint64
				case "deadline":
					table.now = func() time.Time { return next.deadline }
					want = context.DeadlineExceeded
				}
				_, err = next.admitHello(raw)
				a.ErrorIs(err, want)
				a.NoError(old.live(helloStage))
				a.Nil(next.provisional)
				a.NoError(next.release(false))
				a.NoError(old.release(false))
				checkDrained(t, pool)
				if other != nil {
					a.NoError(foreign.live(helloStage))
					a.NoError(foreign.release(false))
					checkDrained(t, other)
				}
				a.Empty(table.hellos)
				a.Empty(route.unknown)
			})
		})
	}
}

func TestAdmissionSharedRetirementBeforeRelease(t *testing.T) {
	for _, action := range []string{"shutdown", "canceled", "hello timeout", "auth timeout", "finish timeout", "unreported", "committed", "failed transport"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				table := newSharedWaits(initialBudgets())
				route := table.selection()
				w, err := table.open(route, listenerID(2), time.Now().Add(time.Second))
				a.NoError(err)
				pool := newAdmission(initialBudgets())
				s := admitted(t, pool, sharedArrival(t, route))
				_, err = s.admitHello(recorded(t).input(t, "client_hello"))
				a.NoError(err)
				time.Sleep(time.Second)
				table.expire(w)
				waitOutcome(t, w, 0)
				var bound bool
				var result waitResult
				switch action {
				case "shutdown":
					pool.shutdown()
				case "canceled":
					s.cancel(context.Canceled)
				case "hello timeout":
					time.Sleep(time.Until(s.deadline))
				default:
					_, err = s.admitProof()
					a.NoError(err)
					if action != "auth timeout" {
						a.NoError(s.approved())
						if action != "finish timeout" {
							found, m := table.bind(route, s.provisional, listenerRequest(w.id))
							a.Same(w, found)
							a.Equal(sharedMatched, m)
							bound = true
						}
					}
					time.Sleep(time.Until(s.deadline))
				}
				synctest.Wait()
				// The failed driver's other admission resources
				// remain occupied until release.
				a.Len(pool.active, 1)
				a.Len(pool.sources, 1)
				result = waitInterrupted
				if bound {
					waitOutcome(t, w, 0)
					a.Len(table.hellos, 1)
					switch action {
					case "committed":
						// Cancellation raced a committed local edit.
						a.True(table.finish(w, s.provisional, searchCommitted))
						result = waitAttached
					case "failed transport":
						a.True(table.finish(w, s.provisional, searchTransport))
					default:
						result = waitStopped
					}
				} else {
					waitOutcome(t, w, waitInterrupted)
					a.Empty(table.hellos)
				}
				a.Empty(route.unknown)
				a.Error(s.release(false))
				waitOutcome(t, w, result)
				a.Empty(table.hellos)
				checkDrained(t, pool)
			})
		})
	}
}

func TestAdmissionSharedVerificationFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		pool := newAdmission(initialBudgets())
		table := newSharedWaits(initialBudgets())
		route := table.selection()
		w, err := table.open(route, listenerID(1), time.Now().Add(time.Second))
		a.NoError(err)
		leg := warmLeg(t, relayMessages)
		approving := make(chan struct{})
		deny := make(chan struct{})
		leg.server.verify = func(context.Context, comparison) error {
			close(approving)
			<-deny
			return ErrVerification
		}
		s := admitted(t, pool, incoming{wire: leg.to, policy: leg.server, start: time.Now(), shared: route})
		done := asyncSend(func() error { _, err := s.accept(); return err })
		c, first, err := leg.client.start(t.Context())
		a.NoError(err)
		a.NoError(writeFrame(leg.from, first))
		v, err := authenticateServer(leg.from, c)
		a.NoError(err)
		defer v.h.discard()
		auth, err := v.initiate(listenerRequest(w.id))
		a.NoError(err)
		a.NoError(writeFrame(leg.from, auth))
		<-approving
		time.Sleep(time.Second)
		table.expire(w)
		waitOutcome(t, w, 0)
		a.Nil(w.bound)
		close(deny)
		a.ErrorIs(<-done, ErrVerification)
		waitOutcome(t, w, waitInterrupted)
		a.Empty(table.hellos)
		a.Empty(route.unknown)
		a.NoError(s.live(authenticated))
		a.NoError(s.release(false))
		checkDrained(t, pool)
	})
}
