package peer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRediscoveryFirstFrameTimeout(t *testing.T) {
	for _, tc := range []struct {
		name   string
		side   role
		source firstFrameOrigin
		index  byte
		action retryAction
		next   byte
	}{
		{"dial from zero", dialer, relayJoin, 0, retryNextIndex, 1},
		{"dial from one", dialer, relayJoin, 1, retryNextIndex, 2},
		{"dial exhausts pool", dialer, relayJoin, 2, retryEnterStable, 0},
		{"listen from zero", listener, relayForward, 0, retryFromZero, 0},
		{"listen from one", listener, relayForward, 1, retryFromZero, 0},
		{"listen last index restarts", listener, relayForward, 2, retryFromZero, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, order := range []string{"alarm first", "hello first", "worker first", "late queue"} {
				t.Run(order, func(t *testing.T) {
					a := require.New(t)
					base := time.Now()
					r, id := startPoolIndex(t, base, tc.side, tc.index)
					received := base.Add(4 * time.Second)
					due := received.Add(10 * time.Second)
					queued := received.Add(time.Second)
					if order == "late queue" {
						queued = due
					}
					end, closeLeg := r.arm(id, tc.source, received, queued)
					if order != "late queue" {
						a.Equal(due, end)
						a.Zero(closeLeg)
						a.Zero(r.alarm(id, due.Add(-time.Nanosecond)))
					}
					switch order {
					case "alarm first":
						closeLeg = r.alarm(id, due)
					case "hello first":
						ok, d := r.validated(id, due)
						a.False(ok)
						closeLeg = d
					case "late queue":
						a.True(end.IsZero())
					}
					if order != "worker first" {
						a.Equal(retryCancelAttempt, closeLeg.action)
						a.Same(id, closeLeg.ticket)
						a.Zero(r.alarm(id, due))
						ok, d := r.validated(id, due)
						a.False(ok)
						a.Zero(d)
						// A close request cannot start the next attempt.
						at, d := r.start(id, due)
						a.True(at.IsZero())
						a.Zero(d)
					}
					// A delayed teardown still consumes pool time.
					after := due.Add(2 * time.Second)
					d := r.finish(id, searchElapsed, after)
					a.Equal(tc.action, d.action)
					a.Equal(tc.next, d.index)
					a.Equal(tc.side == listener, d.delay > 0)
					a.NotSame(id, d.ticket)
					limit := base.Add(30 * time.Second)
					if d.action == retryEnterStable {
						limit = after.Add(120 * time.Second)
					}
					a.Equal(limit.Sub(after), d.remaining)
					at, none := r.start(d.ticket, after.Add(time.Second))
					a.Equal(limit, at)
					a.Zero(none)
				})
			}
		})
	}
}

func TestRediscoveryStaleCallbacks(t *testing.T) {
	for _, side := range []role{listener, dialer} {
		a := require.New(t)
		base := time.Now()
		r, old := startPoolIndex(t, base, side, 0)
		source := r.origin()
		_, none := r.arm(old, source, base, base)
		a.Zero(none)
		d := r.finish(old, searchTransport, base)
		a.Equal(retryFromZero, d.action)
		a.NotSame(old, d.ticket)
		next := base.Add(time.Second)
		_, none = r.start(d.ticket, next)
		a.Zero(none)
		due, none := r.arm(d.ticket, source, next, next)
		a.Zero(none)
		saved := *r
		late := base.Add(time.Hour)
		for _, stale := range []*retryTicket{nil, old, new(retryTicket)} {
			a.Zero(r.alarm(stale, late))
			ok, none := r.validated(stale, late)
			a.False(ok)
			a.Zero(none)
			at, none := r.start(stale, late)
			a.True(at.IsZero())
			a.Zero(none)
			at, none = r.arm(stale, source, base, late)
			a.True(at.IsZero())
			a.Zero(none)
			for _, outcome := range []attemptResult{searchTransport, searchElapsed, searchTerminal, searchCommitted} {
				a.Zero(r.finish(stale, outcome, late))
			}
		}
		// No duplicate receipt or setup callback can reset the clock.
		at, none := r.arm(d.ticket, source, next, late)
		a.True(at.IsZero())
		a.Zero(none)
		a.Equal(saved, *r)
		ok, none := r.validated(d.ticket, due.Add(-time.Nanosecond))
		a.True(ok)
		a.Zero(none)
		a.Zero(r.alarm(d.ticket, late))
		a.Equal(retryAttached, r.finish(d.ticket, searchCommitted, late).action)
		a.Zero(r.finish(d.ticket, searchTerminal, late))
		a.Zero(r.alarm(d.ticket, late))
	}
}

func TestRediscoveryListenerWaitsForForwardedMessage(t *testing.T) {
	a := require.New(t)
	base := time.Now()
	r, id := startPoolIndex(t, base, listener, 1)
	// No forwarded Message. Neither the relay's independent grace nor
	// the passage of a first-frame interval consumes a pool index.
	later := base.Add(18 * time.Second)
	a.Zero(r.alarm(id, later))
	ok, d := r.validated(id, later)
	a.False(ok)
	a.Zero(d)
	received := base.Add(19 * time.Second)
	end, d := r.arm(id, relayForward, received, received.Add(8*time.Second))
	a.Equal(base.Add(29*time.Second), end)
	a.Zero(d)
	// The first receipt is authoritative, including its queue time.
	a.Equal(retryCancelAttempt, r.alarm(id, end).action)
	d = r.finish(id, searchElapsed, end)
	a.Equal(retryFromZero, d.action)
	a.Equal(time.Second, d.remaining)
	at, d := r.start(d.ticket, base.Add(poolBudget))
	a.True(at.IsZero())
	a.Equal(retryEnterStable, d.action)
	a.Equal(120*time.Second, d.remaining)
}

func TestRediscoveryInvalidOriginAndClock(t *testing.T) {
	for _, tc := range []struct {
		name          string
		source        firstFrameOrigin
		received, now time.Duration
	}{
		{"wrong side", relayForward, 0, 0},
		{"wrong service", brokerTransport, 0, 0},
		{"unknown", 0, 0, 0},
		{"previous attempt", relayJoin, -1, 0},
		{"future", relayJoin, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			base := time.Now()
			r, id := startPoolIndex(t, base, dialer, 0)
			at, d := r.arm(id, tc.source, base.Add(tc.received), base.Add(tc.now))
			a.True(at.IsZero())
			a.Equal(retryStop, d.action)
		})
	}
	base := time.Now()
	r, id := startPoolIndex(t, base, listener, 0)
	a := require.New(t)
	a.Zero(r.alarm(id, base.Add(time.Second)))
	a.Equal(retryStop, r.finish(id, searchTransport, base).action)
}

func TestRediscoveryDelayedTransportClose(t *testing.T) {
	for _, side := range []role{dialer, listener} {
		for _, index := range []byte{1, 2} {
			a := require.New(t)
			base := time.Now()
			r, id := startPoolIndex(t, base, side, index)
			received := base.Add(3 * time.Second)
			due, none := r.arm(id, r.origin(), received, received)
			a.Zero(none)
			// An independent transport failure occurs before the
			// watchdog. Teardown crosses its deadline. A delayed
			// timer may request a close but cannot change the cause.
			a.Zero(r.alarm(id, due.Add(-time.Nanosecond)))
			a.Equal(retryCancelAttempt, r.alarm(id, due).action)
			after := due.Add(time.Nanosecond)
			d := r.finish(id, searchTransport, after)
			a.Equal(retryFromZero, d.action)
			a.Positive(d.delay)
			a.Zero(d.index)
			a.Equal(base.Add(poolBudget).Sub(after), d.remaining)
			a.Zero(r.finish(id, searchElapsed, after))
		}
	}
}
