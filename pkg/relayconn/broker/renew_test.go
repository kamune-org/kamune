package broker

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOwnerFairRenewals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		now := &testClock{source: time.Now}
		r, err := newRegistry(now, registryCaps())
		a.NoError(err)
		l := own(t, joinRegistry(t, r, now, clientAddr), roleListen)
		o := l.owner
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		out := make(chan recordHandoff, handleLimit)
		a.ErrorIs(o.run(ctx, nil), errLimit)
		a.ErrorIs(o.run(ctx, make(chan recordHandoff, handleLimit+1)), errLimit)
		go func() { done <- o.run(ctx, out) }()
		synctest.Wait()
		a.ErrorIs(o.run(ctx, out), errClosed)
		var active []*registrationHandle
		for i := range handleLimit {
			h, replies := l.start(t, testListener(i+1))
			e := l.accept(t, replies.sender)
			a.Same(h, e.handle)
			active = append(active, h)
		}
		_, _, err = o.begin(l.intent(t, testListener(500)))
		a.ErrorIs(err, errLimit)
		synctest.Wait()
		time.Sleep(30*time.Second - time.Nanosecond)
		a.Empty(out)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		a.Len(out, len(active))
		seen := make(map[*registrationHandle]bool)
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
			a.ErrorIs(<-h.settled, errUncertain)
		}
		cancel()
		a.ErrorIs(<-done, context.Canceled)
		a.Empty(o.live)
		a.Empty(o.late)
		a.Nil(o.c.keys)
	})
}

func TestOwnerSilentAndIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		now := &testClock{source: time.Now}
		r, err := newRegistry(now, registryCaps())
		a.NoError(err)
		l := own(t, joinRegistry(t, r, now, clientAddr), roleListen)
		o := l.owner
		out := make(chan recordHandoff, maxRetries)
		done := make(chan error, 1)
		go func() { done <- o.run(t.Context(), out) }()
		synctest.Wait()
		time.Sleep(100 * time.Millisecond)
		h, first := l.start(t, testListener(1))
		r.discard(first.sender)
		synctest.Wait()
		time.Sleep(matchWait - time.Nanosecond)
		synctest.Wait()
		a.Len(out, maxRetries)
		select {
		case <-h.done:
			t.Fatal("early loss of the original delivery window")
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		<-h.done
		a.ErrorIs(h.cause, errUncertain)
		a.ErrorIs(<-h.settled, errUncertain)
		time.Sleep(matchWait)
		synctest.Wait()
		o.c.mu.Lock()
		remaining := len(o.late)
		o.c.mu.Unlock()
		a.Zero(remaining)
		time.Sleep(84 * time.Second)
		a.ErrorIs(<-done, errExpired)
		a.Nil(o.c.keys)
	})
}

func TestOwnerQuietClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		now := &testClock{source: time.Now}
		r, err := newRegistry(now, registryCaps())
		a.NoError(err)
		l := own(t, joinRegistry(t, r, now, clientAddr), roleListen)
		o := l.owner
		done := make(chan error, 1)
		go func() { done <- o.run(t.Context(), make(chan recordHandoff)) }()
		h, first := l.start(t, testListener(1))
		r.discard(first.sender)
		synctest.Wait()
		at := time.Now()
		o.close()
		a.ErrorIs(<-done, errClosed)
		a.Equal(at, time.Now())
		a.ErrorIs(<-h.settled, errUncertain)
	})
}
