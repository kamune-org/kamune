package peer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestOwnedSearchDisabledPoolRole(t *testing.T) {
	for _, tc := range []string{"disabled before", "neither direction", "disabled during", "disabled at timeout", "disable between samples"} {
		t.Run(tc, func(t *testing.T) {
			a := require.New(t)
			lo, hi := testLocalOwner(t), testLocalOwner(t)
			position, err := pairOrder(lo.book.key.Identity(), hi.book.key.Identity())
			a.NoError(err)
			if position == pairHi {
				lo, hi = hi, lo
			}
			// Reverse the stable roles for the initial handshake.
			x, y := directChat(t, lo, hi, "")
			id := x.attached.id
			pairDirect(t, x, y, establishPair)
			x.interrupt()
			y.interrupt()
			for _, test := range []struct {
				o      *localOwner
				r      records
				stable role
			}{
				{lo, x, listener}, {hi, y, dialer},
			} {
				o := test.o
				s := chooseRetry(t, o, viaRelay)
				active := make(chan struct{})
				if test.stable == listener {
					s.dial = active
				} else {
					s.listen = active
				}
				switch tc {
				case "disabled before":
					close(active)
				case "neither direction":
					s.dial, s.listen = nil, nil
				}
				q, d, err := o.rediscover(t.Context(), test.r, id, searchTransport, s, false)
				if tc == "neither direction" {
					a.ErrorIs(err, ErrRouting)
					a.Nil(q)
					a.Equal(retryStop, d.action)
					continue
				}
				a.NoError(err)
				if tc == "disabled before" {
					a.Equal(retryEnterStable, d.action)
					a.Equal(test.stable, d.side)
					a.Equal(s.deployment, q.selection.deployment)
					end, none, err := q.claim(d.ticket, s)
					a.NoError(err)
					a.Equal(q.clock.phaseStart.Add(stableBudget), end)
					a.Zero(none)
					continue
				}
				a.Equal(retryBeginPool, d.action)
				a.NotEqual(test.stable, d.side)
				end, none, err := q.claim(d.ticket, s)
				a.NoError(err)
				a.Zero(none)
				if tc == "disabled during" {
					next, err := q.report(d.ticket, searchOccupied)
					a.NoError(err)
					a.Equal(retryNextIndex, next.action)
					close(active)
					at, stopped, err := q.claim(next.ticket, s)
					a.True(at.IsZero())
					a.ErrorIs(err, ErrRouting)
					a.Equal(retryStop, stopped.action)
				} else {
					result := searchElapsed
					if tc == "disable between samples" {
						result = searchTransport
						var samples int
						o.now = func() time.Time {
							samples++
							if samples == 1 {
								return end.Add(-time.Nanosecond)
							}
							if samples == 2 {
								close(active)
							}
							return end
						}
					} else {
						o.now = func() time.Time { return end }
						close(active)
					}
					next, err := q.report(d.ticket, result)
					a.ErrorIs(err, ErrRouting)
					a.Equal(retryStop, next.action)
				}
			}
		})
	}
}

func TestOwnedSearchEligibilityChanges(t *testing.T) {
	for _, tc := range []string{"missing", "missing denied", "expiry during backoff", "expiry denied", "root absent", "clock uncertain", "revoked", "suspended", "unresolved"} {
		t.Run(tc, func(t *testing.T) {
			a := require.New(t)
			o, _, x, _, id := retryDrop(t)
			s := chooseRetry(t, o, viaRelay)
			key := peerstate.ID(id)
			deny := tc == "missing denied" || tc == "expiry denied"
			switch tc {
			case "missing", "missing denied":
				loseData(t, o, id)
			case "root absent":
				a.NoError(o.port.Apply(nil, func(l *peerstate.Ledger) error { l.Sessions[key].Pool = peerstate.Root{}; return nil }))
			}
			now := time.Now()
			if tc == "expiry during backoff" || tc == "expiry denied" {
				now = now.Add(peerstate.IdleLimit - 10*time.Second)
				o.now = func() time.Time { return now }
			}
			q, d, err := o.rediscover(t.Context(), x, id, searchTransport, s, deny)
			if tc == "missing denied" {
				a.ErrorIs(err, peerstate.ErrEligibility)
				a.Equal(retryStop, d.action)
				return
			}
			a.NoError(err)
			switch tc {
			case "missing", "root absent":
				a.Equal(retryEnterStable, d.action)
				want := peerstate.ContinueOrNew
				if tc == "missing" {
					want = peerstate.Fallback
				}
				a.Equal(want, q.clock.plan.mode)
				return
			case "clock uncertain":
				a.NoError(o.port.Apply(nil, func(l *peerstate.Ledger) error { l.Uncertain = true; return nil }))
			case "revoked":
				a.NoError(o.revoke(s.pin, s.before))
			case "suspended", "unresolved":
				a.NoError(o.port.Apply(nil, func(l *peerstate.Ledger) error {
					r := l.Peers[s.pin.Identity]
					check, err := r.Arm(r.PairRevision)
					if err != nil {
						return err
					}
					if tc == "suspended" {
						_, _, err = r.Compare(check, peerstate.Generation{}, false)
						return err
					}
					return r.Lose(check)
				}))
			default:
				_, none, err := q.claim(d.ticket, s)
				a.NoError(err)
				a.Zero(none)
				d, err = q.report(d.ticket, searchTransport)
				a.NoError(err)
				a.Equal(retryFromZero, d.action)
				now = now.Add(10 * time.Second)
			}
			at, d, err := q.claim(d.ticket, s)
			a.True(at.IsZero())
			if tc == "expiry during backoff" {
				a.NoError(err)
				a.Equal(retryEnterStable, d.action)
				a.Equal(peerstate.Fallback, q.clock.plan.mode)
				a.Equal(stableBudget, d.remaining)
			} else {
				a.Error(err)
				a.Equal(retryStop, d.action)
			}
			if tc == "expiry during backoff" || tc == "expiry denied" {
				entry := localState(t, o).Sessions[key]
				a.True(entry.Pool == (peerstate.Root{}))
				a.Empty(entry.ReplacedBy)
			}
			a.Empty(o.held)
		})
	}
}

func TestOwnedSearchPendingOwner(t *testing.T) {
	a := require.New(t)
	dial, _, x, _, id := retryDrop(t)
	s := chooseRetry(t, dial, viaRelay)
	reserved, err := dial.begin(t.Context(), dialer, id, false)
	a.NoError(err)
	q, d, err := dial.rediscover(t.Context(), x, id, searchTransport, s, false)
	a.NoError(err)
	a.Equal(retryBusy, d.action)
	a.Same(reserved, dial.held[id])
	dial.now = func() time.Time { return q.clock.ready }
	at, d, err := q.claim(d.ticket, s)
	a.NoError(err)
	a.True(at.IsZero())
	a.Equal(retryBusy, d.action)
	a.Same(reserved, dial.held[id])
	a.NoError(reserved.abandon())
	nextTime := q.clock.ready
	dial.now = func() time.Time { return nextTime }
	at, d, err = q.claim(d.ticket, s)
	a.NoError(err)
	a.False(at.IsZero())
	a.Zero(d)

}

func TestOwnedSearchReplacementBusy(t *testing.T) {
	a := require.New(t)
	dial, listen, _, y, id := retryDrop(t)
	// A real fallback publishes A -> B on the opposite listener.
	// No other request may open a route through A while B owns it.
	s := chooseRetry(t, listen, viaRelay)
	q, d, err := listen.rediscover(t.Context(), y, id, searchTransport, s, false)
	a.NoError(err)
	loseData(t, listen, id)
	p := directPolicy(listen)
	p.prior = id
	left, right := directExchange(t, dial, listen, p, directPolicy(dial))
	a.NoError(left.err)
	a.NoError(right.err)
	a.Equal(newSession, left.outcome)
	a.NotEqual(id, left.id)
	at, d, err := q.claim(d.ticket, s)
	a.ErrorIs(err, peerstate.ErrBusy)
	a.True(at.IsZero())
	a.Equal(retryStop, d.action)
	a.Nil(listen.held[id])
	a.NotNil(listen.links[right.id])
}
