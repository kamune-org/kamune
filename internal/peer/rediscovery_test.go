package peer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func relayPlan(side role) retryPlan {
	return retryPlan{service: viaRelay, history: freshSearch, hasPool: true,
		last: side, stable: listener, position: pairLo, mode: peerstate.ContinueOnly}
}

func TestRediscoveryEntry(t *testing.T) {
	start := time.Now()
	for _, tc := range []struct {
		name string
		edit func(*retryPlan)
		want retryAction
		side role
	}{
		{"keep previous dialer", func(p *retryPlan) {}, retryBeginPool, dialer},
		{"last listener", func(p *retryPlan) { p.last = listener }, retryBeginPool, listener},
		{"fallback allowed", func(p *retryPlan) { p.mode = peerstate.ContinueOrNew }, retryBeginPool, dialer},
		{"known missing or expired", func(p *retryPlan) { p.mode = peerstate.Fallback }, retryEnterStable, listener},
		{"no root", func(p *retryPlan) { p.hasPool = false }, retryEnterStable, listener},
		{"broker skips pool", func(p *retryPlan) { p.service = viaBroker }, retryEnterStable, listener},
		{"skip interrupted pool", func(p *retryPlan) { p.history = interruptedPool }, retryEnterStable, listener},
		{"higher identity dials", func(p *retryPlan) { p.hasPool = false; p.position = pairHi; p.stable = dialer; p.last = listener }, retryEnterStable, dialer},
		{"no stable listener", func(p *retryPlan) { p.hasPool = false; p.stable = 0 }, retryStop, 0},
		{"disabled direction", func(p *retryPlan) { p.service = viaBroker; p.stable = dialer }, retryStop, 0},
		{"interrupted discovery", func(p *retryPlan) { p.history = interruptedSearch }, retryStop, 0},
		{"unknown budget", func(p *retryPlan) { p.history = 0 }, retryStop, 0},
		{"unknown service", func(p *retryPlan) { p.service = 0 }, retryStop, 0},
		{"unknown role", func(p *retryPlan) { p.last = 0 }, retryStop, 0},
		{"invalid order", func(p *retryPlan) { p.position = 0 }, retryStop, 0},
		{"new", func(p *retryPlan) { p.mode = peerstate.Fresh }, retryStop, 0},
		{"recovery", func(p *retryPlan) { p.mode = peerstate.Recovery }, retryStop, 0},
		{"unknown mode", func(p *retryPlan) { p.mode = 0 }, retryStop, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			p := relayPlan(dialer)
			tc.edit(&p)
			r, d := beginSearch(p, start)
			a.Equal(tc.want, d.action)
			a.Equal(tc.side, d.side)
			a.Zero(d.index)
			if d.action == retryStop {
				a.Nil(d.ticket)
				a.Zero(d.remaining)
				a.Equal(searchEnded, r.stage)
				return
			}
			if d.action == retryBeginPool {
				a.Equal(poolPhase, d.phase)
				a.Equal(30*time.Second, d.remaining)
			} else {
				a.Equal(retryEnterStable, d.action)
				a.Equal(stablePhase, d.phase)
				a.Equal(120*time.Second, d.remaining)
			}
			a.Equal(p, r.plan)
			a.Equal(start, r.phaseStart)
			a.Equal(start.Add(d.remaining), r.phaseEnd)
			end, next := r.start(d.ticket, start)
			a.Equal(r.phaseEnd, end)
			a.Zero(next)
		})
	}
	_, d := beginSearch(relayPlan(dialer), time.Time{})
	require.New(t).Equal(retryStop, d.action)
}

// Begin at a nonzero index through actual service outcomes. Both the
// setup time here and any later backoff count against the same budget.
func startPoolIndex(t *testing.T, base time.Time, side role, index byte) (*rediscovery, *retryTicket) {
	t.Helper()
	a := require.New(t)
	r, d := beginSearch(relayPlan(side), base)
	end := base.Add(30 * time.Second)
	for i := byte(0); ; i++ {
		now := base.Add(time.Duration(i) * time.Second)
		a.Equal(i, d.index)
		a.Equal(side, d.side)
		at, none := r.start(d.ticket, now)
		a.Zero(none)
		a.Equal(end, at)
		if i == index {
			return r, d.ticket
		}
		d = r.finish(d.ticket, searchOccupied, now)
		a.Equal(retryNextIndex, d.action)
		a.Zero(d.delay)
	}
}

func TestRediscoveryPoolResponses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		side    role
		result  attemptResult
		want    retryAction
		index   byte
		backoff bool
	}{
		{"missing dial", dialer, searchMissing, retryNextIndex, 2, false},
		{"occupied dial", dialer, searchOccupied, retryNextIndex, 2, false},
		{"stale listener slot", listener, searchOccupied, retryNextIndex, 2, false},
		{"missing is not a listener response", listener, searchMissing, retryStop, 1, false},
		{"dialer busy session", dialer, searchBusy, retryBusy, 1, true},
		{"listener busy session", listener, searchBusy, retryBusy, 1, true},
		{"dial transport", dialer, searchTransport, retryFromZero, 0, true},
		{"listen transport", listener, searchTransport, retryFromZero, 0, true},
		{"terminal dial", dialer, searchTerminal, retryStop, 1, false},
		{"terminal listen", listener, searchTerminal, retryStop, 1, false},
		{"unclassified", dialer, 0, retryStop, 1, false},
		{"timeout without deadline", dialer, searchElapsed, retryStop, 1, false},
		{"no handoff", listener, searchCommitted, retryStop, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			base := time.Now()
			r, id := startPoolIndex(t, base, tc.side, 1)
			d := r.finish(id, tc.result, base.Add(4*time.Second))
			a.Equal(tc.want, d.action)
			a.Equal(tc.index, d.index)
			a.Equal(tc.backoff, d.delay > 0)
			if tc.want == retryStop {
				a.Nil(d.ticket)
				return
			}
			a.NotSame(id, d.ticket)
			a.Equal(26*time.Second, d.remaining)
			end, none := r.start(d.ticket, base.Add(11*time.Second))
			a.Zero(none)
			a.Equal(base.Add(30*time.Second), end)
		})
	}
}

func TestRediscoveryPoolExhaustion(t *testing.T) {
	for _, side := range []role{dialer, listener} {
		for _, enabled := range []bool{false, true} {
			a := require.New(t)
			base := time.Now()
			p := relayPlan(side)
			if !enabled {
				p.stable = 0
			}
			r, d := beginSearch(p, base)
			for i := range 3 {
				a.Equal(byte(i), d.index)
				end, none := r.start(d.ticket, base)
				a.Zero(none)
				a.Equal(base.Add(poolBudget), end)
				result := searchOccupied
				if side == dialer {
					result = searchMissing
				}
				d = r.finish(d.ticket, result, base)
			}
			if enabled {
				a.Equal(retryEnterStable, d.action)
				a.Equal(listener, d.side)
				a.Equal(120*time.Second, d.remaining)
				a.Zero(d.index)
			} else {
				a.Equal(retryStop, d.action)
				a.Nil(d.ticket)
			}
		}
	}
}
