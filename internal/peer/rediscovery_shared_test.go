package peer

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func reversedDrop(t *testing.T) (*localOwner, *localOwner, records, records, sessionID) {
	t.Helper()
	a := require.New(t)
	lo, hi := testLocalOwner(t), testLocalOwner(t)
	pos, err := pairOrder(lo.book.key.Identity(), hi.book.key.Identity())
	a.NoError(err)
	if pos == pairHi {
		lo, hi = hi, lo
	}
	x, y := directChat(t, lo, hi, "")
	id := x.attached.id
	pairDirect(t, x, y, establishPair)
	x.interrupt()
	y.interrupt()
	return lo, hi, x, y, id
}

func TestSharedSearchPhaseBoundary(t *testing.T) {
	for _, entry := range []string{"initial", "pool timeout", "pool exhausted", "busy at expiry", "backoff", "missing root"} {
		t.Run(entry, func(t *testing.T) {
			a := require.New(t)
			o, _, x, _, id := reversedDrop(t)
			now := time.Now()
			o.now = func() time.Time { return now }
			service := viaRelay
			if entry == "initial" {
				service = viaBroker
			}
			standing := entry != "missing root"
			l, err := o.selectListener(chooseRetry(t, o, service), standing)
			a.NoError(err)
			a.Equal(standing, l.standing)
			table := l.route.table
			hello := func() *provisionalHello {
				h, err := table.hello(l.route, now.Add(waitBudget))
				a.NoError(err)
				return h
			}
			var q *ownedSearch
			var d retryDecision
			var old *retryTicket
			if entry != "initial" {
				q, d, err = o.rediscover(t.Context(), x, id, searchTransport, l.choice, false)
				a.NoError(err)
				a.Equal(retryBeginPool, d.action)
				if entry == "pool exhausted" {
					for range 2 {
						_, _, err = q.claim(d.ticket, l.choice)
						a.NoError(err)
						d, err = q.report(d.ticket, searchMissing)
						a.NoError(err)
					}
				}
				end, none, err := q.claim(d.ticket, l.choice)
				a.NoError(err)
				a.Zero(none)
				if entry == "backoff" || entry == "missing root" {
					now = end.Add(-time.Second)
					d, err = q.report(d.ticket, searchTransport)
					a.NoError(err)
					a.Equal(retryFromZero, d.action)
					if entry == "missing root" {
						a.NoError(o.port.Apply(nil, func(l *peerstate.Ledger) error {
							l.Sessions[peerstate.ID(id)].Pool = peerstate.Root{}
							return nil
						}))
					}
				}
				if entry != "pool exhausted" && entry != "missing root" {
					now = end
				}
				old = d.ticket
			}

			// Same-tick hellos on opposite sides of the transition.
			before := hello()
			start := now
			var after *provisionalHello
			p := o.port.(*testStatePort)
			p.after = func(*peerstate.Ledger) error {
				after = hello()
				// Stable can already have expired when the first
				// storage check finally publishes. A timely hello
				// must still be able to complete.
				if entry == "initial" || entry == "pool timeout" {
					now = start.Add(stableBudget)
				}
				return nil
			}
			switch entry {
			case "initial":
				q, d, err = o.rediscover(t.Context(), x, id, searchTransport, l.choice, false)
			case "backoff", "missing root":
				// The switch is after this inspection. A hello
				// during it is still from the previous phase.
				_, d, err = q.claim(d.ticket, l.choice)
				a.NoError(err)
				_, m := table.bind(l.route, after, listenerRequest(id))
				a.Equal(sharedNoWait, m)
				after = hello()
			case "pool exhausted":
				d, err = q.report(d.ticket, searchMissing)
			case "busy at expiry":
				d, err = q.report(d.ticket, searchBusy)
			default:
				d, err = q.report(d.ticket, searchElapsed)
			}
			p.after = nil
			a.NoError(err)
			a.Equal(retryEnterStable, d.action)
			a.Equal(listener, d.side)
			a.Nil(d.ticket)
			if entry == "busy at expiry" {
				a.Positive(d.delay)
			}
			a.Same(q, q.wait.search)
			a.Equal(start, q.wait.at)
			a.Equal(start.Add(stableBudget), q.wait.end)
			a.Equal(q.clock.phaseEnd, q.wait.end)
			a.Equal(sharedWindow, q.clock.stage)
			a.True(before.at.Equal(after.at))
			_, m := table.bind(l.route, before, listenerRequest(id))
			a.Equal(sharedNoWait, m)
			stale, err := q.report(old, searchTerminal)
			a.NoError(err)
			a.Zero(stale)
			now = q.wait.end
			table.expire(q.wait)
			waitOutcome(t, q.wait, 0)
			w, m := table.bind(l.route, after, listenerRequest(id))
			a.Equal(sharedMatched, m)
			a.Same(q.wait, w)
			a.True(table.finish(w, after, searchCommitted))
			a.Equal(waitAttached, q.awaitShared())
			a.Empty(table.hellos)
			a.Empty(table.waits)
		})
	}
}

func TestSharedSearchDirectSuccessor(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		a := require.New(t)
		lo, hi, x, _, id := reversedDrop(t)
		l, err := lo.selectListener(chooseRetry(t, lo, viaBroker), true)
		a.NoError(err)
		q, _, err := lo.rediscover(t.Context(), x, id, searchTransport, l.choice, false)
		a.NoError(err)
		old := q.wait
		if fallback {
			loseData(t, lo, id)
		}
		p := directPolicy(hi)
		p.prior = id
		local, remote := directExchange(t, lo, hi, p, directPolicy(lo))
		a.NoError(local.err)
		a.NoError(remote.err)
		a.Equal(fallback, local.id != id)
		waitOutcome(t, old, waitStopped)
		local.interrupt()
		remote.interrupt()
		q, _, err = lo.rediscover(t.Context(), local.records, local.id, searchTransport, l.choice, false)
		a.NoError(err)
		a.NotSame(old, q.wait)
		l.route.table.expire(old)
		l.route.table.stop(old)
		waitOutcome(t, q.wait, 0)
		l.retire()
		waitOutcome(t, q.wait, waitStopped)
	}
}

func TestSharedSearchCancellationBeforeLastUnknown(t *testing.T) {
	for _, disable := range []bool{false, true} {
		a := require.New(t)
		o, _, x, _, id := reversedDrop(t)
		now := time.Now()
		o.now = func() time.Time { return now }
		s := chooseRetry(t, o, viaBroker)
		stop := make(chan struct{})
		s.listen = stop
		l, err := o.selectListener(s, true)
		a.NoError(err)
		ctx, cancel := context.WithCancel(t.Context())
		q, _, err := o.rediscover(ctx, x, id, searchTransport, l.choice, false)
		a.NoError(err)
		tbl := l.route.table
		h, err := tbl.hello(l.route, now.Add(waitBudget))
		a.NoError(err)
		now = q.wait.end
		if disable {
			close(stop)
		} else {
			cancel()
		}
		tbl.discard(h)
		waitOutcome(t, q.wait, waitStopped)
		a.Equal(waitStopped, q.awaitShared())
		cancel()
	}
}

func TestSharedSearchOwnershipAndIdleRevocation(t *testing.T) {
	a := require.New(t)
	lo, hi, x, y, id := reversedDrop(t)
	s := chooseRetry(t, lo, viaBroker)
	l, err := lo.selectListener(s, true)
	a.NoError(err)
	_, err = hi.selectListener(s, true)
	a.ErrorIs(err, ErrRouting)
	remote := chooseRetry(t, hi, viaBroker)
	remote.shared = l
	_, d, err := hi.rediscover(t.Context(), y, id, searchTransport, remote, false)
	a.ErrorIs(err, ErrRouting)
	a.Equal(retryStop, d.action)
	a.Len(lo.drops, 1)
	copied := *l
	copied.retire()
	a.True(l.active())

	// No active window or candidate yet. Revoke with a connection
	// still waiting and deliberately delay the service callback.
	pool := newAdmission(initialBudgets())
	slot := admitted(t, pool, sharedArrival(t, l.route))
	a.NoError(lo.revoke(s.pin, s.before))
	a.False(l.active())
	_, err = slot.admitHello(recorded(t).input(t, "client_hello"))
	a.ErrorIs(err, ErrRouting)
	a.Nil(slot.provisional)
	a.NoError(slot.release(false))
	checkDrained(t, pool)
	a.Empty(lo.listeners.hellos)
	_, d, err = lo.rediscover(t.Context(), x, id, searchTransport, l.choice, false)
	a.ErrorIs(err, peerstate.ErrOwner)
	a.Equal(retryStop, d.action)
}

func TestSharedSearchSelectionLifetime(t *testing.T) {
	for _, action := range []string{"caller", "retire", "disable", "revoke", "shutdown", "expiry"} {
		t.Run(action, func(t *testing.T) {
			a := require.New(t)
			o, _, x, _, id := reversedDrop(t)
			s := chooseRetry(t, o, viaBroker)
			disabled := make(chan struct{})
			s.listen = disabled
			l, err := o.selectListener(s, true)
			a.NoError(err)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			q, d, err := o.rediscover(ctx, x, id, searchTransport, l.choice, false)
			a.NoError(err)
			a.Equal(retryEnterStable, d.action)
			tbl := l.route.table
			if action == "expiry" {
				tbl.now = func() time.Time { return q.wait.end }
				tbl.expire(q.wait)
				a.Equal(waitInterrupted, q.awaitShared())
				return
			}
			h, err := tbl.hello(l.route, time.Now().Add(waitBudget))
			a.NoError(err)
			chanResult := make(chan waitResult, 1)
			go func() { chanResult <- q.awaitShared() }()
			switch action {
			case "caller":
				cancel()
			case "retire":
				l.retire()
			case "disable":
				close(disabled)
			case "revoke":
				a.NoError(o.revoke(s.pin, s.before))
			case "shutdown":
				a.NoError(o.shutdown())
			}
			select {
			case result := <-chanResult:
				a.Equal(waitStopped, result)
			case <-time.After(3 * time.Second):
				t.Fatal("listener wait leaked")
			}
			if action == "caller" {
				a.Len(tbl.hellos, 1)
				_, m := tbl.bind(l.route, h, request{mode: wantNew})
				a.Equal(sharedUnrelatedNew, m)
			}
			a.Empty(tbl.waits)
			a.Empty(tbl.hellos)
			a.Empty(l.route.unknown)
		})
	}
}
