package peer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRediscoveryDeadlineEquality(t *testing.T) {
	for _, tc := range []struct {
		name    string
		side    role
		service retryService
		source  firstFrameOrigin
		end     time.Duration
		next    retryAction
	}{
		{"relay dial", dialer, viaRelay, relayJoin, poolBudget, retryEnterStable},
		{"relay listen", listener, viaRelay, relayForward, poolBudget, retryEnterStable},
		{"broker dial", dialer, viaBroker, brokerTransport, stableBudget, retryStop},
		{"broker listen", listener, viaBroker, brokerTransport, stableBudget, retryStop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := time.Now()
			end := base.Add(tc.end)
			p := relayPlan(tc.side)
			p.service = tc.service
			if tc.side == dialer {
				p.position, p.stable = pairHi, dialer
			}
			for _, delta := range []time.Duration{0, time.Nanosecond, time.Minute} {
				for _, event := range []string{"setup", "queue", "registration", "handoff", "timer", "timer then refusal", "timeout during cleanup"} {
					t.Run(event+"/"+delta.String(), func(t *testing.T) {
						a := require.New(t)
						r, d := beginSearch(p, base)
						id := d.ticket
						now := end.Add(delta)
						if event == "queue" {
							at, d := r.start(id, now)
							a.True(at.IsZero())
							a.Equal(tc.next, d.action)
							a.Zero(r.alarm(id, now))
							return
						}
						at, d := r.start(id, base)
						a.Equal(end, at)
						a.Equal(retryNone, d.action)
						switch event {
						case "setup":
							d = r.alarm(id, now)
						case "registration":
							at, d = r.arm(id, tc.source, now, now)
							a.True(at.IsZero())
						case "timeout during cleanup":
							// Release after an earlier first-frame timeout.
							at, d = r.arm(id, tc.source, base, base)
							a.Equal(base.Add(waitBudget), at)
							a.Zero(d)
							d = r.alarm(id, at)
						default:
							// Arrange a tie between watchdog and phase.
							start := end.Add(-waitBudget)
							at, d = r.arm(id, tc.source, start, start)
							a.Equal(end, at)
							a.Zero(d)
							if event == "handoff" {
								ok, next := r.validated(id, now)
								a.False(ok)
								d = next
							} else {
								d = r.alarm(id, now)
							}
						}
						a.Equal(retryCancelAttempt, d.action)
						a.Zero(r.alarm(id, now))
						if event == "timer then refusal" {
							a.Equal(retryStop, r.finish(id, searchTerminal, now).action)
							a.Zero(r.finish(id, searchElapsed, now))
							return
						}
						d = r.finish(id, searchElapsed, now)
						a.Equal(tc.next, d.action)
						if tc.next == retryEnterStable {
							a.Equal(now, r.phaseStart)
							a.Equal(now.Add(120*time.Second), r.phaseEnd)
							a.Equal(stablePhase, d.phase)
							a.Zero(d.index)
						} else {
							a.Nil(d.ticket)
						}
						a.Zero(r.alarm(id, now.Add(time.Hour)))
					})
				}
			}
		})
	}
}

func TestRediscoveryTimelyHandoff(t *testing.T) {
	for _, service := range []retryService{viaRelay, viaBroker} {
		for _, side := range []role{dialer, listener} {
			for _, tc := range []struct {
				name   string
				result attemptResult
				want   retryAction
			}{
				{"confirmed", searchCommitted, retryAttached},
				{"failed verification", searchTerminal, retryStop},
				{"lost connection", searchTransport, retryEnterStable},
				{"session still busy", searchBusy, retryEnterStable},
			} {
				t.Run(tc.name, func(t *testing.T) {
					a := require.New(t)
					p := relayPlan(side)
					p.service = service
					if side == dialer {
						p.stable, p.position = dialer, pairHi
					}
					base := time.Now()
					r, d := beginSearch(p, base)
					id := d.ticket
					end, none := r.start(id, base)
					a.Zero(none)
					// The original phase deadline caps the first frame.
					start := end.Add(-time.Second)
					at, none := r.arm(id, r.origin(), start, start)
					a.Zero(none)
					a.Equal(end, at)
					ok, none := r.validated(id, end.Add(-time.Nanosecond))
					a.True(ok)
					a.Zero(none)
					a.Zero(r.alarm(id, end))
					after := end.Add(30 * time.Second)
					a.Zero(r.alarm(id, after))
					ok, none = r.validated(id, after)
					a.False(ok)
					a.Zero(none)
					want := tc.want
					if service == viaBroker && want == retryEnterStable {
						want = retryStop
					}
					d = r.finish(id, tc.result, after)
					a.Equal(want, d.action)
					a.Zero(r.alarm(id, after))
					a.Zero(r.finish(id, searchTransport, after))
				})
			}
		}
	}
}

func TestRediscoveryBusyBackoffAcrossPhase(t *testing.T) {
	for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Second} {
		for _, side := range []role{dialer, listener} {
			a := require.New(t)
			base := time.Now()
			r, id := startPoolIndex(t, base, side, 1)
			end := base.Add(poolBudget)
			armed := end.Add(-time.Second)
			_, none := r.arm(id, r.origin(), armed, armed)
			a.Zero(none)
			ok, none := r.validated(id, armed)
			a.True(ok)
			a.Zero(none)
			now := end.Add(offset)
			d := r.finish(id, searchBusy, now)
			a.GreaterOrEqual(d.delay, 250*time.Millisecond)
			a.LessOrEqual(d.delay, 300*time.Millisecond)
			ready := now.Add(d.delay)
			if offset < 0 {
				a.Equal(retryBusy, d.action)
				a.Equal(time.Nanosecond, d.remaining)
				d = r.alarm(d.ticket, end)
				a.Equal(ready.Sub(end), d.delay)
			}
			a.Equal(retryEnterStable, d.action)
			a.Equal(stableBudget, d.remaining)
			at, wait := r.start(d.ticket, ready.Add(-time.Nanosecond))
			a.True(at.IsZero())
			a.Same(d.ticket, wait.ticket)
			a.Equal(retryWait, wait.action)
			a.Equal(time.Nanosecond, wait.delay)
			at, none = r.start(d.ticket, ready)
			a.Zero(none)
			a.Equal(r.phaseStart.Add(stableBudget), at)
		}
	}
}

func TestRediscoveryAfterHandoffUsesOriginalPhase(t *testing.T) {
	a := require.New(t)
	base := time.Now()
	r, id := startPoolIndex(t, base, dialer, 2)
	start := base.Add(3 * time.Second)
	end, none := r.arm(id, relayJoin, start, start)
	a.Zero(none)
	ok, none := r.validated(id, start)
	a.True(ok)
	a.Zero(none)
	a.Zero(r.alarm(id, end))
	d := r.finish(id, searchTransport, base.Add(27*time.Second))
	a.Equal(retryFromZero, d.action)
	a.Equal(3*time.Second, d.remaining)
	a.Positive(d.delay)
	// Phase timer fires during backoff. A queued task cannot reclaim
	// its old index or refresh the new stable window.
	d2 := r.alarm(d.ticket, base.Add(poolBudget))
	a.Equal(retryEnterStable, d2.action)
	a.Equal(listener, d2.side)
	at, none := r.start(d.ticket, base.Add(time.Hour))
	a.True(at.IsZero())
	a.Zero(none)
	a.Equal(base.Add(poolBudget+stableBudget), r.phaseEnd)
}

func TestRediscoveryStableRetry(t *testing.T) {
	a := require.New(t)
	base := time.Now()
	p := relayPlan(listener)
	p.position, p.stable, p.hasPool = pairHi, dialer, false
	r, d := beginSearch(p, base)
	for i, result := range []attemptResult{searchMissing, searchOccupied, searchBusy, searchTransport, searchElapsed} {
		now := base.Add(time.Duration(i) * 20 * time.Second)
		at, none := r.start(d.ticket, now)
		a.Equal(base.Add(120*time.Second), at)
		a.Zero(none)
		if result == searchElapsed {
			at, none = r.arm(d.ticket, relayJoin, now, now)
			a.Zero(none)
			now = at
		}
		d = r.finish(d.ticket, result, now)
		want := retrySameRoute
		if result == searchBusy {
			want = retryBusy
		}
		a.Equal(want, d.action)
		a.Positive(d.delay)
		a.Equal(stablePhase, d.phase)
		a.Equal(dialer, d.side)
		a.Zero(d.index)
		a.Equal(base.Add(stableBudget).Sub(now), d.remaining)
	}
	a.Equal(retryStop, r.alarm(d.ticket, base.Add(stableBudget)).action)
	a.Zero(r.finish(d.ticket, searchTransport, base.Add(time.Hour)))
}

func BenchmarkRediscoveryPoolToStable(b *testing.B) {
	base := time.Now()
	p := relayPlan(dialer)
	b.ReportAllocs()
	for b.Loop() {
		r, d := beginSearch(p, base)
		for range 3 {
			r.start(d.ticket, base)
			d = r.finish(d.ticket, searchMissing, base)
		}
		if d.action != retryEnterStable {
			b.Fatal("missing stable decision")
		}
	}
}
