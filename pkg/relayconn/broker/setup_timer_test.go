package broker

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testSetupTimer(t testing.TB, now *testClock, s *setupService, jitter uint8) (*setupTimer, *servicePeer) {
	t.Helper()
	approval := setupApproval{pin: s.signer.Identity(), route: clientRoute}
	x, first, err := startSetup(reserve(now, clientRoute), approval, jitter)
	require.New(t).NoError(err)
	t.Cleanup(x.attempt.close)
	p := &servicePeer{s: s, route: serverRoute, client: x.attempt, id: x.attempt.state.id, probe: first[0]}
	return x, p
}

func awaitRetry(t testing.TB, x *setupTimer, now *testClock, first [][]byte, base time.Duration) [][]byte {
	t.Helper()
	a := require.New(t)
	empty, at, err := x.poll()
	a.NoError(err)
	a.Empty(empty)
	wait := at.Sub(now.Now())
	a.GreaterOrEqual(wait, base)
	a.LessOrEqual(wait, base+base*time.Duration(x.jitter)/100)
	now.move(wait - 1)
	empty, again, err := x.poll()
	a.NoError(err)
	a.Empty(empty)
	a.Equal(at, again)
	now.move(1)
	copyWire, none, err := x.poll()
	a.NoError(err)
	a.Zero(none)
	a.Equal(first, copyWire)
	a.NoError(x.written())
	return copyWire
}

func TestSetupTimerLostFlights(t *testing.T) {
	for _, jitter := range []uint8{0, 20} {
		a := require.New(t)
		now := newTestClock()
		s := service(t, now, setupCaps())
		x, p := testSetupTimer(t, now, s, jitter)
		budget := now.Now().Add(setupBudget)
		assertLast := func() {
			empty, at, err := x.poll()
			a.NoError(err)
			a.Empty(empty)
			a.Equal(budget, at)
		}
		accept := func(raw []byte) [][]byte {
			out, ready, err := x.accept(clientRoute, raw)
			a.NoError(err)
			a.False(ready)
			return out.wire
		}
		_, _, err := x.poll()
		a.ErrorIs(err, errFlight)
		a.NoError(x.written())
		a.ErrorIs(x.written(), errFlight)
		p.send(t, p.probe, 1) // lose first B
		probe := [][]byte{p.probe}
		second := awaitRetry(t, x, now, probe, 500*time.Millisecond)
		p.cookie = p.send(t, second[0], 1)[0]
		third := awaitRetry(t, x, now, probe, time.Second)
		last := p.send(t, third[0], 1)[0]
		assertLast()
		p.c = accept(p.cookie)
		a.Len(p.c, 2)
		a.NoError(x.written())
		a.Empty(accept(last))
		a.Equal(p.cookie, x.attempt.state.in.challenge.b[:])

		p.send(t, p.c[1], 0)
		// Delay the first broker response. An early retry on the
		// service's clock cannot force a resend or another signing.
		now.move(450 * time.Millisecond)
		p.flight = p.send(t, p.c[0], 7)
		a.Empty(accept(p.flight[1]))
		a.Empty(accept(p.flight[3]))
		now.move(x.retryAt.Sub(now.Now()))
		retry, _, err := x.poll()
		a.NoError(err)
		a.Equal(p.c, retry)
		a.NoError(x.written())
		for _, piece := range retry {
			p.reject(t, piece, errRetries)
		}
		retry = awaitRetry(t, x, now, p.c, time.Second)
		assertLast()
		cached := p.send(t, retry[0], 7)
		a.Equal(p.flight, cached)
		p.reject(t, retry[1], errRetries)
		for i := len(cached) - 1; i >= 0; i-- {
			wire := accept(cached[i])
			if i == 0 {
				a.Len(wire, 1)
				p.confirm = wire[0]
			} else {
				a.Empty(wire)
			}
		}
		origin := now.Now()
		a.NoError(x.written())
		ready := p.send(t, p.confirm, 1)[0]
		confirm := [][]byte{p.confirm}
		second = awaitRetry(t, x, now, confirm, 500*time.Millisecond)
		a.Equal(ready, p.send(t, second[0], 1)[0])
		third = awaitRetry(t, x, now, confirm, time.Second)
		assertLast()
		p.ready = p.send(t, third[0], 1)[0]
		a.Equal(ready, p.ready)
		a.Equal(origin, x.attempt.state.timeZero)
		_, complete, err := x.accept(clientRoute, p.ready)
		a.NoError(err)
		a.True(complete)
		_, complete, err = x.accept(clientRoute, p.ready)
		a.False(complete)
		a.ErrorIs(err, errFlight)
		c, err := takeRecords(x.attempt)
		a.NoError(err)
		a.Equal(origin, c.ch.start)
		c.close()
	}
}

func TestSetupTimerNoiseAndDelay(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	s := service(t, now, setupCaps())
	x, p := testSetupTimer(t, now, s, 0)
	end := now.Now().Add(setupBudget)
	a.NoError(x.written())
	wrong := bytes.Clone(p.send(t, p.probe, 1)[0])
	wrong[7]++
	for range 8 {
		now.move(250 * time.Millisecond)
		_, ready, err := x.accept(clientRoute, wrong)
		a.NoError(err)
		a.False(ready)
	}
	retry, _, err := x.poll()
	a.NoError(err)
	a.Equal([][]byte{p.probe}, retry)
	now.move(time.Second)
	a.NoError(x.written())
	_, next, err := x.poll()
	a.NoError(err)
	a.Equal(now.Now().Add(time.Second), next)
	// Continual invalid input cannot postpone the original cutoff.
	for now.Now().Before(end) {
		_, _, err := x.accept(serverRoute, wrong)
		a.NoError(err)
		wire, _, err := x.poll()
		a.NoError(err)
		if len(wire) > 0 {
			a.NoError(x.written())
		}
		now.move(250 * time.Millisecond)
	}
	_, _, err = x.accept(clientRoute, wrong)
	a.ErrorIs(err, errExpired)
	a.Nil(x.attempt.state.clientKey)
	a.Empty(x.attempt.state.flight)
	_, _, err = startSetup(reserve(now, clientRoute), setupApproval{}, 21)
	a.ErrorIs(err, errLimit)
}

func TestSetupTimerTerminalFailure(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	s := service(t, now, setupCaps())
	x, p := testSetupTimer(t, now, s, 0)
	a.NoError(x.written())
	out, _, err := x.accept(clientRoute, p.send(t, p.probe, 1)[0])
	a.NoError(err)
	a.NoError(x.written())
	p.send(t, out.wire[0], 0)
	proof := p.send(t, out.wire[1], 7)
	// A rejected envelope is recoverable. A malformed complete
	// logical hello returns the same error from a discarded state.
	_, _, err = x.accept(clientRoute, proof[0][:20])
	a.NoError(err)
	proof[0][serverOffset]++
	for _, piece := range proof {
		_, _, err = x.accept(clientRoute, piece)
	}
	a.ErrorIs(err, errWire)
	a.Nil(x.attempt.state.clientKey)
	_, err = x.deadline()
	a.ErrorIs(err, errClosed)
}

func TestSetupTimerFirstConfirmLimit(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	s := service(t, now, setupCaps())
	res := reserve(now, clientRoute)
	res.limits.idle = 1
	approval := setupApproval{pin: s.signer.Identity(), route: clientRoute}
	x, first, err := startSetup(res, approval, 0)
	a.NoError(err)
	t.Cleanup(x.attempt.close)
	p := &servicePeer{s: s, route: serverRoute}
	a.NoError(x.written())
	parts, _, err := x.accept(clientRoute, p.send(t, first[0], 1)[0])
	a.NoError(err)
	a.NoError(x.written())
	p.send(t, parts.wire[0], 0)
	proof := p.send(t, parts.wire[1], 7)
	var confirm setupResult
	for _, piece := range proof {
		confirm, _, err = x.accept(clientRoute, piece)
		a.NoError(err)
	}
	at := now.Now()
	end, err := x.deadline()
	a.NoError(err)
	a.Equal(at.Add(time.Second), end)
	ready := p.send(t, confirm.wire[0], 1)[0]
	now.move(100 * time.Millisecond)
	a.NoError(x.written())
	retry := awaitRetry(t, x, now, confirm.wire, 500*time.Millisecond)
	a.Equal(ready, p.send(t, retry[0], 1)[0])
	none, next, err := x.poll()
	a.NoError(err)
	a.Empty(none)
	a.Equal(end, next)
	now.move(end.Sub(now.Now()))
	_, complete, err := x.accept(clientRoute, ready)
	a.ErrorIs(err, errExpired)
	a.False(complete)
	a.Nil(x.attempt.state.pending)
}
