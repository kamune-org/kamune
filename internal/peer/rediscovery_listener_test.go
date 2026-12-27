package peer

import (
	"context"
	"encoding/base32"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

type listenerFixture struct {
	*sharedWaits
	route *listenerRevision
	at    time.Time
}

func newListenerFixture() *listenerFixture {
	f := &listenerFixture{sharedWaits: newSharedWaits(initialBudgets()), at: time.Now()}
	f.now = func() time.Time { return f.at }
	f.route = f.selection()
	return f
}

func listenerID(i int) sessionID {
	var v [15]byte
	v[0], v[1] = byte(i), byte(i>>8)
	return sessionID(base32.StdEncoding.EncodeToString(v[:]))
}

func listenerRequest(id sessionID) request {
	return request{mode: continueOrNew, id: id, generation: generation{1}}
}

func (f *listenerFixture) start(t testing.TB, i int, window time.Duration) *listenerWait {
	t.Helper()
	w, err := f.open(f.route, listenerID(i), f.at.Add(window))
	require.New(t).NoError(err)
	return w
}

func (t *sharedWaits) open(s *listenerRevision, id sessionID, end time.Time) (*listenerWait, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.openLocked(listenerStamp{at: t.now(), route: s, order: t.sequence}, id, end)
}

func (t *sharedWaits) hello(s *listenerRevision, deadline time.Time) (*provisionalHello, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.helloLocked(s, t.now(), deadline, nil)
}

func (f *listenerFixture) frame(t testing.TB) *provisionalHello {
	t.Helper()
	h, err := f.hello(f.route, f.at.Add(waitBudget))
	require.New(t).NoError(err)
	return h
}

func waitOutcome(t testing.TB, w *listenerWait, want waitResult) {
	t.Helper()
	a := require.New(t)
	select {
	case <-w.done:
		a.NotZero(want)
		a.Equal(want, w.result)
	default:
		a.Zero(want)
	}
}

func TestSharedWaitsReversedRequests(t *testing.T) {
	a := require.New(t)
	f := newListenerFixture()
	first := f.start(t, 1, time.Second)
	second := f.start(t, 2, stableBudget)
	f.at = first.end.Add(-time.Nanosecond)
	h1, h2, h3 := f.frame(t), f.frame(t), f.frame(t)
	a.Nil(first.bound)
	a.Nil(second.bound)
	a.Len(f.hellos, 3)
	f.at = first.end
	f.expire(first)
	waitOutcome(t, first, 0)

	w, m := f.bind(f.route, h2, listenerRequest(second.id))
	a.Equal(sharedMatched, m)
	a.Same(second, w)
	other, m := f.bind(f.route, h3, request{mode: wantNew})
	a.Nil(other)
	a.Equal(sharedUnrelatedNew, m)
	waitOutcome(t, first, 0)
	w, m = f.bind(f.route, h1, listenerRequest(first.id))
	a.Equal(sharedMatched, m)
	a.Same(first, w)

	// A valid local attachment can finish after discovery expiry.
	f.at = second.end.Add(time.Second)
	f.expire(first)
	f.expire(second)
	a.False(f.finish(second, h1, searchCommitted))
	a.True(f.finish(first, h1, searchCommitted))
	waitOutcome(t, first, waitAttached)
	waitOutcome(t, second, 0)
	a.True(f.finish(second, h2, searchCommitted))
	waitOutcome(t, second, waitAttached)
	f.expire(first)
	f.stop(first)
	waitOutcome(t, first, waitAttached)
	a.Empty(f.hellos)
	a.Empty(f.waits)
}

func TestSharedWaitsOnlyTimelyUnknownsRetain(t *testing.T) {
	for _, other := range []string{"matched elsewhere", "new", "rejected", "evicted", "invalid request"} {
		t.Run(other, func(t *testing.T) {
			a := require.New(t)
			f := newListenerFixture()
			pre := f.frame(t)
			w := f.start(t, 1, time.Second)
			otherWait := f.start(t, 2, stableBudget)
			h := f.frame(t)
			f.at = w.end
			late := f.frame(t)
			f.expire(w)
			waitOutcome(t, w, 0)
			switch other {
			case "matched elsewhere":
				found, m := f.bind(f.route, h, listenerRequest(otherWait.id))
				a.Same(otherWait, found)
				a.Equal(sharedMatched, m)
			case "new":
				_, m := f.bind(f.route, h, request{mode: wantNew})
				a.Equal(sharedUnrelatedNew, m)
			case "invalid request":
				_, m := f.bind(f.route, h, request{mode: wantRecovery})
				a.Equal(sharedInvalid, m)
			default:
				f.discard(h)
				f.discard(h)
			}
			// No need to wait for unrelated Confirm, an earlier
			// hello, a late arrival or another alarm.
			waitOutcome(t, w, waitInterrupted)
			waitOutcome(t, otherWait, 0)
			for _, c := range []*provisionalHello{pre, late} {
				found, m := f.bind(f.route, c, listenerRequest(w.id))
				a.Nil(found)
				a.Equal(sharedNoWait, m)
			}
		})
	}
}

func TestSharedWaitsStrictExpiry(t *testing.T) {
	for _, delta := range []time.Duration{-1, 0, 1} {
		for _, timerFirst := range []bool{true, false} {
			a := require.New(t)
			f := newListenerFixture()
			w := f.start(t, 1, time.Second)
			f.at = w.end.Add(delta)
			if timerFirst {
				f.expire(w)
			}
			h := f.frame(t)
			f.at = w.end.Add(time.Second)
			req := listenerRequest(w.id)
			req.mode = wantFallback
			got, m := f.bind(f.route, h, req)
			if delta < 0 {
				a.Same(w, got)
				a.Equal(sharedMatched, m)
				a.True(f.finish(w, h, searchCommitted))
				waitOutcome(t, w, waitAttached)
			} else {
				a.Nil(got)
				a.Equal(sharedNoWait, m)
				waitOutcome(t, w, waitInterrupted)
			}
		}
	}
}

func TestSharedWaitsInterruptionAndRefusal(t *testing.T) {
	for _, result := range []attemptResult{searchBusy, searchTransport, searchTerminal} {
		a := require.New(t)
		f := newListenerFixture()
		w := f.start(t, 1, time.Second)
		winner, duplicate, unknown := f.frame(t), f.frame(t), f.frame(t)
		f.at = w.end
		got, m := f.bind(f.route, winner, listenerRequest(w.id))
		a.Same(w, got)
		a.Equal(sharedMatched, m)
		f.discard(winner)
		for _, candidate := range []*provisionalHello{winner, duplicate} {
			got, m = f.bind(f.route, candidate, listenerRequest(w.id))
			a.Nil(got)
			if candidate == winner {
				a.Equal(sharedInvalid, m)
			} else {
				a.Equal(sharedDuplicate, m)
			}
		}
		a.False(f.finish(w, duplicate, searchBusy))
		a.False(f.finish(w, winner, searchElapsed))
		waitOutcome(t, w, 0)
		a.True(f.finish(w, winner, result))
		a.False(f.finish(w, winner, searchCommitted))
		if result == searchTerminal {
			waitOutcome(t, w, waitStopped)
			_, m = f.bind(f.route, unknown, listenerRequest(w.id))
			a.Equal(sharedNoWait, m)
		} else {
			waitOutcome(t, w, 0)
			f.discard(unknown)
			waitOutcome(t, w, waitInterrupted)
		}
		a.Empty(f.hellos)
	}
}

func TestSharedWaitsSameTickReissue(t *testing.T) {
	a := require.New(t)
	f := newListenerFixture()
	first := f.start(t, 1, stableBudget)
	early, old := f.frame(t), f.frame(t)
	_, m := f.bind(f.route, old, listenerRequest(first.id))
	a.Equal(sharedMatched, m)
	f.stop(first)
	waitOutcome(t, first, waitStopped)
	current := f.start(t, 1, stableBudget)
	a.Equal(first.at, current.at)
	f.stop(first)
	f.expire(first)
	a.False(f.finish(first, old, searchCommitted))
	a.False(f.finish(current, old, searchCommitted))
	_, m = f.bind(f.route, early, listenerRequest(current.id))
	a.Equal(sharedNoWait, m)
	h := f.frame(t)
	copied := *h
	_, m = f.bind(f.route, &copied, listenerRequest(current.id))
	a.Equal(sharedInvalid, m)
	other := f.selection()
	_, m = f.bind(other, h, listenerRequest(current.id))
	a.Equal(sharedInvalid, m)
	_, m = f.bind(f.route, h, listenerRequest(current.id))
	a.Equal(sharedMatched, m)
	wrong := *current
	a.False(f.finish(&wrong, h, searchTerminal))
	waitOutcome(t, current, 0)
	a.True(f.finish(current, h, searchCommitted))
	waitOutcome(t, current, waitAttached)
}

func TestSharedWaitsRouteRetirement(t *testing.T) {
	a := require.New(t)
	f := newListenerFixture()
	other := f.selection()
	w1 := f.start(t, 1, stableBudget)
	w2 := f.start(t, 2, stableBudget)
	w3, err := f.open(other, listenerID(3), w1.end)
	a.NoError(err)
	one, two := f.frame(t), f.frame(t)
	three, err := f.hello(other, w3.end)
	a.NoError(err)
	_, m := f.bind(f.route, one, listenerRequest(w1.id))
	a.Equal(sharedMatched, m)
	f.retire(f.route)
	f.retire(f.route)
	waitOutcome(t, w1, waitStopped)
	waitOutcome(t, w2, waitStopped)
	waitOutcome(t, w3, 0)
	a.Len(f.hellos, 1)
	a.False(f.finish(w1, one, searchCommitted))
	_, m = f.bind(f.route, two, listenerRequest(w2.id))
	a.Equal(sharedInvalid, m)
	_, err = f.open(f.route, w1.id, w1.end)
	a.ErrorIs(err, ErrRouting)
	_, err = f.hello(f.route, w1.end)
	a.ErrorIs(err, ErrRouting)
	reopened := newListenerFixture()
	_, err = reopened.open(other, w3.id, w3.end)
	a.ErrorIs(err, ErrRouting)
	reopened.stop(w3)
	reopened.retire(other)
	_, m = f.bind(other, three, listenerRequest(w3.id))
	a.Equal(sharedMatched, m)
	a.True(f.finish(w3, three, searchCommitted))
	waitOutcome(t, w3, waitAttached)
}

func TestSharedWaitsBounds(t *testing.T) {
	a := require.New(t)
	f := newListenerFixture()
	end := f.at.Add(stableBudget)
	_, err := f.open(f.route, "", end)
	a.ErrorIs(err, ErrRouting)
	_, err = f.open(f.route, listenerID(1), end.Add(1))
	a.ErrorIs(err, ErrState)
	_, err = f.open(f.route, listenerID(1), f.at)
	a.ErrorIs(err, context.DeadlineExceeded)
	_, err = f.hello(f.route, f.at)
	a.ErrorIs(err, context.DeadlineExceeded)

	for i := range peerstate.SessionLimit {
		f.start(t, i, stableBudget)
	}
	first := f.waits[listenerID(0)]
	_, err = f.open(f.route, first.id, end)
	a.ErrorIs(err, peerstate.ErrBusy)
	for range f.capacity {
		f.frame(t)
	}
	a.Len(f.hellos, 512)
	f.at = end
	f.expire(first)
	waitOutcome(t, first, 0)
	_, err = f.open(f.route, listenerID(256), end.Add(time.Second))
	a.ErrorIs(err, ErrAdmission)
	_, err = f.hello(f.route, end.Add(time.Second))
	a.ErrorIs(err, ErrAdmission)
	f.stop(first)
	f.start(t, 256, time.Second)
	for h := range f.hellos {
		f.discard(h)
		break
	}
	f.frame(t)
	a.Len(f.hellos, 512)
	a.Len(f.waits, peerstate.SessionLimit)
	f.retire(f.route)
	a.Empty(f.waits)
	a.Empty(f.hellos)

	f = newListenerFixture()
	f.sequence = math.MaxUint64 - 1
	w := f.start(t, 0, stableBudget)
	_, err = f.hello(f.route, w.end)
	a.ErrorIs(err, ErrAdmission)
	_, err = f.open(f.route, listenerID(1), w.end)
	a.ErrorIs(err, ErrAdmission)
	a.Equal(uint64(math.MaxUint64), f.sequence)
	f.stop(w)
	waitOutcome(t, w, waitStopped)
}

func TestSharedWaitsCancellationRace(t *testing.T) {
	for range 100 {
		a := require.New(t)
		f := newListenerFixture()
		w := f.start(t, 1, time.Second)
		h := f.frame(t)
		f.at = w.end
		var group sync.WaitGroup
		var attached bool
		group.Go(func() {
			if _, m := f.bind(f.route, h, listenerRequest(w.id)); m == sharedMatched {
				attached = f.finish(w, h, searchCommitted)
			}
		})
		group.Go(func() { f.stop(w) })
		group.Go(func() { f.expire(w) })
		group.Wait()
		if attached {
			waitOutcome(t, w, waitAttached)
		} else {
			waitOutcome(t, w, waitStopped)
		}
		a.False(f.finish(w, h, searchTerminal))
		f.discard(h)
		a.Empty(f.hellos)
		a.Empty(f.waits)
	}
}

func BenchmarkSharedWaitsFull(b *testing.B) {
	f := newListenerFixture()
	// Only the final hello in a full table was timely. Every
	// earlier handshake began before any of these windows.
	for range f.capacity - 2 {
		f.frame(b)
	}
	for i := range peerstate.SessionLimit {
		f.start(b, i, stableBudget)
	}
	f.frame(b)
	f.at = f.at.Add(stableBudget)
	end := f.at.Add(waitBudget)
	b.ReportAllocs()
	for b.Loop() {
		h, err := f.hello(f.route, end)
		if err != nil {
			b.Fatal(err)
		}
		f.discard(h)
	}
}

func TestSharedWaitsSecondTimelyConnection(t *testing.T) {
	for _, result := range []attemptResult{searchBusy, searchTransport} {
		a := require.New(t)
		f := newListenerFixture()
		w := f.start(t, 1, time.Second)
		other, first := f.frame(t), f.frame(t)
		f.at = w.end
		_, m := f.bind(f.route, first, listenerRequest(w.id))
		a.Equal(sharedMatched, m)
		// RFC007 transport timeout or a busy session. Neither a
		// discovery alarm nor a stale close can retire the other hello.
		a.False(f.finish(w, first, searchElapsed))
		a.True(f.finish(w, first, result))
		waitOutcome(t, w, 0)
		a.Len(f.hellos, 1)
		f.expire(w)
		got, m := f.bind(f.route, other, listenerRequest(w.id))
		a.Same(w, got)
		a.Equal(sharedMatched, m)
		a.False(f.finish(w, first, searchTerminal))
		a.True(f.finish(w, other, searchCommitted))
		waitOutcome(t, w, waitAttached)
		a.Empty(f.hellos)
		a.Empty(f.route.unknown)
	}
}

func TestSharedWaitsCopiedSelection(t *testing.T) {
	a := require.New(t)
	f := newListenerFixture()
	first, second := f.frame(t), f.frame(t)
	copyOfRoute := *f.route
	end := f.at.Add(stableBudget)
	_, err := f.open(&copyOfRoute, listenerID(1), end)
	a.ErrorIs(err, ErrRouting)
	_, err = f.hello(&copyOfRoute, end)
	a.ErrorIs(err, ErrRouting)
	f.retire(&copyOfRoute)
	f.discard(first)
	w := f.start(t, 1, stableBudget)
	f.at = end
	f.expire(w)
	waitOutcome(t, w, waitInterrupted)
	f.discard(second)
	f.retire(f.route)
	_, err = f.open(&copyOfRoute, listenerID(1), end.Add(time.Second))
	a.ErrorIs(err, ErrRouting)
	a.Empty(f.hellos)
	a.Empty(f.waits)
}
