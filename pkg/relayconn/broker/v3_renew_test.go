package broker

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestV3OwnerFairRenewals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		now := &clockV3{source: time.Now}
		r, err := newRegistryV3(now, registryCapsV3())
		a.NoError(err)
		l := ownV3(t, joinRegistryV3(t, r, now, clientAddrV3), v3Listen)
		o := l.owner
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		out := make(chan v3Handoff, v3HandleLimit)
		a.ErrorIs(o.run(ctx, nil), errV3Limit)
		a.ErrorIs(o.run(ctx, make(chan v3Handoff, v3HandleLimit+1)), errV3Limit)
		go func() { done <- o.run(ctx, out) }()
		synctest.Wait()
		a.ErrorIs(o.run(ctx, out), errV3Closed)
		var active []*v3Handle
		for i := range v3HandleLimit {
			h, replies := l.start(t, listenerV3(i+1))
			e := l.accept(t, replies.sender)
			a.Same(h, e.handle)
			active = append(active, h)
		}
		_, _, err = o.begin(l.intent(t, listenerV3(500)))
		a.ErrorIs(err, errV3Limit)
		synctest.Wait()
		time.Sleep(30*time.Second - time.Nanosecond)
		a.Empty(out)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		a.Len(out, len(active))
		seen := make(map[*v3Handle]bool)
		for range active {
			response := l.send(t, <-out)
			e := l.accept(t, response.sender)
			a.EqualValues(2, e.response.number)
			a.False(seen[e.handle])
			seen[e.handle] = true
		}
		// Cancellation wakes a quiescent scheduler and releases the
		// caller before an unreachable broker confirms anything.
		for _, h := range active {
			a.True(seen[h])
			a.NoError(o.cancel(h))
			<-h.done
			a.ErrorIs(h.cause, context.Canceled)
		}
		synctest.Wait()
		a.Len(out, len(active))
		// Leave output saturated through every retry and the cutoff.
		time.Sleep(time.Minute)
		synctest.Wait()
		for _, h := range active {
			a.ErrorIs(<-h.settled, errV3Uncertain)
		}
		cancel()
		a.ErrorIs(<-done, context.Canceled)
		a.Empty(o.live)
		a.Empty(o.late)
		a.Nil(o.c.keys)
	})
}

func TestV3OwnerSilentAndIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		now := &clockV3{source: time.Now}
		r, err := newRegistryV3(now, registryCapsV3())
		a.NoError(err)
		l := ownV3(t, joinRegistryV3(t, r, now, clientAddrV3), v3Listen)
		o := l.owner
		out := make(chan v3Handoff, v3MaxRetries)
		done := make(chan error, 1)
		go func() { done <- o.run(t.Context(), out) }()
		synctest.Wait()
		time.Sleep(100 * time.Millisecond)
		h, first := l.start(t, listenerV3(1))
		r.discard(first.sender)
		synctest.Wait()
		time.Sleep(v3MatchWait - time.Nanosecond)
		synctest.Wait()
		a.Len(out, v3MaxRetries)
		select {
		case <-h.done:
			t.Fatal("early loss of the original delivery window")
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		<-h.done
		a.ErrorIs(h.cause, errV3Uncertain)
		a.ErrorIs(<-h.settled, errV3Uncertain)
		time.Sleep(v3MatchWait)
		synctest.Wait()
		o.c.mu.Lock()
		remaining := len(o.late)
		o.c.mu.Unlock()
		a.Zero(remaining)
		time.Sleep(84 * time.Second)
		a.ErrorIs(<-done, errV3Expired)
		a.Nil(o.c.keys)
	})
}

func TestV3OwnerQuietClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		now := &clockV3{source: time.Now}
		r, err := newRegistryV3(now, registryCapsV3())
		a.NoError(err)
		l := ownV3(t, joinRegistryV3(t, r, now, clientAddrV3), v3Listen)
		o := l.owner
		done := make(chan error, 1)
		go func() { done <- o.run(t.Context(), make(chan v3Handoff)) }()
		h, first := l.start(t, listenerV3(1))
		r.discard(first.sender)
		synctest.Wait()
		at := time.Now()
		o.close()
		a.ErrorIs(<-done, errV3Closed)
		a.Equal(at, time.Now())
		a.ErrorIs(<-h.settled, errV3Uncertain)
	})
}
