package peer

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

func chooseRetry(t *testing.T, o *localOwner, service retryService) retrySelection {
	t.Helper()
	a := require.New(t)
	pin, err := o.pins.Snapshot(t.Context())
	a.NoError(err)
	current := revision(localState(t, o), pin.Identity)
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if o.routeStop == nil {
		o.routeStop = make(chan struct{})
	}
	return retrySelection{
		owner: o.routeStop, epoch: make(chan struct{}),
		dial: make(chan struct{}), listen: make(chan struct{}),
		pin: pin, before: current, service: service,
		deployment: freshKey(t).Identity(),
	}
}

func retryDrop(t *testing.T) (*localOwner, *localOwner, records, records, sessionID) {
	t.Helper()
	dial, listen := testLocalOwner(t), testLocalOwner(t)
	x, y := directChat(t, dial, listen, "")
	id := x.attached.id
	pairDirect(t, x, y, establishPair)
	x.interrupt()
	y.interrupt()
	return dial, listen, x, y, id
}

func TestOwnedSearchExactLoss(t *testing.T) {
	a := require.New(t)
	dial, listen, x, y, id := retryDrop(t)
	for _, tc := range []struct {
		o        *localOwner
		r, wrong records
		side     role
	}{
		{dial, x, y, dialer}, {listen, y, x, listener},
	} {
		o := tc.o
		s := chooseRetry(t, o, viaRelay)
		before := localState(t, o)
		_, _, err := o.rediscover(t.Context(), tc.wrong, id, searchTransport, s, false)
		a.ErrorIs(err, peerstate.ErrOwner)
		req, d, err := o.rediscover(t.Context(), tc.r, id, searchTransport, s, true)
		a.NoError(err)
		a.Equal(retryBeginPool, d.action)
		a.Equal(tc.side, d.side)
		a.Equal(peerstate.ContinueOnly, req.clock.plan.mode)
		a.Equal(s.before, req.loss.prior.Before)
		a.NotZero(req.loss.prior.Before.Generation)
		a.Empty(o.held)
		a.Empty(o.drops)
		_, _, err = o.rediscover(t.Context(), tc.r, id, searchTransport, s, true)
		a.ErrorIs(err, peerstate.ErrOwner)
		end, none, err := req.claim(d.ticket, s)
		a.NoError(err)
		a.Equal(req.clock.phaseStart.Add(poolBudget), end)
		a.Zero(none)
		at, none, err := req.claim(d.ticket, s)
		a.NoError(err)
		a.True(at.IsZero())
		a.Zero(none)
		for i := range 3 {
			old := d.ticket
			d, err = req.report(old, searchOccupied)
			a.NoError(err)
			a.NotSame(old, d.ticket)
			none, err = req.report(old, searchTerminal)
			a.NoError(err)
			a.Zero(none)
			if i < 2 {
				a.Equal(retryNextIndex, d.action)
				a.Equal(byte(i+1), d.index)
			} else {
				a.Equal(retryEnterStable, d.action)
				stable := dialer
				if req.clock.plan.position == pairLo {
					stable = listener
				}
				a.Equal(stable, d.side)
				a.Equal(stablePhase, d.phase)
			}
			at, none, err = req.claim(d.ticket, s)
			a.NoError(err)
			a.Zero(none)
			if i < 2 {
				a.Equal(end, at)
			} else {
				a.Equal(req.clock.phaseStart.Add(stableBudget), at)
			}
		}
		d, err = req.report(d.ticket, searchTerminal)
		a.NoError(err)
		a.Equal(retryStop, d.action)
		after := localState(t, o)
		a.Equal(before.Sessions, after.Sessions)
		a.Equal(before.Peers, after.Peers)
		a.Empty(o.held)
	}
}

func TestOwnedSearchPublicationBeforeUse(t *testing.T) {
	a := require.New(t)
	dial, listen := testLocalOwner(t), testLocalOwner(t)
	x, y := directChat(t, dial, listen, "")
	id := x.attached.id
	pairDirect(t, x, y, establishPair)
	s := chooseRetry(t, dial, viaBroker)
	_, _, err := dial.rediscover(t.Context(), x, id, searchTransport, s, false)
	a.ErrorIs(err, peerstate.ErrBusy)

	// done is closed, but cleanup has not entered the store.
	cleanup := sync.OnceFunc(x.invalidate())
	defer cleanup()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	a.ErrorIs(x.waitForEnd(ctx, s), context.Canceled)
	a.Empty(dial.drops)
	const n = 12
	results := make(chan error, n)
	for range n {
		go func() {
			_, d, err := dial.rediscover(t.Context(), x, id, searchTransport, s, false)
			if err == nil && d.action != retryEnterStable {
				err = ErrState
			}
			results <- err
		}()
	}
	select {
	case <-results:
		t.Fatal("claimed an interruption before End publication")
	default:
	}
	cleanup()
	var accepted int
	for range n {
		if err := <-results; err == nil {
			accepted++
		} else {
			a.ErrorIs(err, peerstate.ErrOwner)
		}
	}
	a.Equal(1, accepted)
	y.interrupt()
}

func TestOwnedSearchStaleDropAndSuccessor(t *testing.T) {
	a := require.New(t)
	dial, listen, old, _, id := retryDrop(t)
	s := chooseRetry(t, dial, viaRelay)
	x, y := directChat(t, dial, listen, id)
	a.Empty(dial.drops)
	_, _, err := dial.rediscover(t.Context(), old, id, searchTransport, s, false)
	a.ErrorIs(err, peerstate.ErrOwner)
	x.interrupt()
	y.interrupt()
	_, _, err = dial.rediscover(t.Context(), old, id, searchTransport, s, false)
	a.ErrorIs(err, peerstate.ErrOwner)
	q, d, err := dial.rediscover(t.Context(), x, id, searchTransport, s, false)
	a.NoError(err)
	a.Equal(uint64(2), q.loss.prior.Owner)
	resumed, _ := directChat(t, listen, dial, id)
	at, decision, err := q.claim(d.ticket, s)
	a.True(at.IsZero())
	a.Equal(retryStop, decision.action)
	a.ErrorIs(err, peerstate.ErrOwner)
	a.NotNil(resumed.out)
	a.Equal(peerstate.Active, localState(t, dial).Sessions[peerstate.ID(id)].State)
}

func TestOwnedSearchSelectionAndTerminalCause(t *testing.T) {
	for _, tc := range []string{"terminal", "no direction", "wrong pin", "pair revision", "no deployment", "owner lifetime", "pair disabled", "unknown service"} {
		t.Run(tc, func(t *testing.T) {
			a := require.New(t)
			o, _, x, _, id := retryDrop(t)
			s := chooseRetry(t, o, viaBroker)
			original := s
			cause := searchTransport
			switch tc {
			case "terminal":
				cause = searchTerminal
			case "no direction":
				s.dial, s.listen = nil, nil
			case "wrong pin":
				s.pin.Number++
			case "pair revision":
				s.before.Number++
			case "no deployment":
				s.deployment = attest.PublicIdentity{}
			case "owner lifetime":
				s.owner = make(chan struct{})
			case "pair disabled":
				closed := make(chan struct{})
				close(closed)
				s.epoch = closed
			case "unknown service":
				s.service = 0
			}
			q, d, err := o.rediscover(t.Context(), x, id, cause, s, false)
			a.Error(err)
			a.Nil(q)
			a.Equal(retryStop, d.action)
			_, _, err = o.rediscover(t.Context(), x, id, searchTransport, original, false)
			a.ErrorIs(err, peerstate.ErrOwner)
			a.Empty(o.held)
		})
	}
}

func TestOwnedSearchNoLossWitness(t *testing.T) {
	for _, tc := range []string{"unpaired", "explicit close", "shutdown", "revoked", "write failed", "invalid clock"} {
		t.Run(tc, func(t *testing.T) {
			a := require.New(t)
			o, other := testLocalOwner(t), testLocalOwner(t)
			x, y := directChat(t, o, other, "")
			id := x.attached.id
			if tc != "unpaired" {
				pairDirect(t, x, y, establishPair)
			}
			s := chooseRetry(t, o, viaRelay)
			switch tc {
			case "explicit close":
				a.NoError(o.disconnect(x))
			case "shutdown":
				a.NoError(o.shutdown())
			case "revoked":
				a.NoError(o.revoke(s.pin, s.before))
			case "write failed":
				o.port.(*testStatePort).after = func(*peerstate.Ledger) error { return errors.New("cannot publish end") }
			case "invalid clock":
				o.now = func() time.Time { return time.Time{} }
			}
			x.interrupt()
			y.interrupt()
			a.Empty(o.drops)
			q, d, err := o.rediscover(t.Context(), x, id, searchTransport, s, false)
			a.Error(err)
			a.Nil(q)
			a.Equal(retryStop, d.action)
			if tc == "write failed" {
				a.ErrorIs(err, ErrOwnerUnavailable)
			}
			if tc == "shutdown" {
				a.ErrorIs(err, ErrShutdown)
			}
		})
	}
}

func TestOwnedSearchClearsUnspentLoss(t *testing.T) {
	for _, tc := range []string{"shutdown", "revoked", "fenced"} {
		t.Run(tc, func(t *testing.T) {
			a := require.New(t)
			o, _, x, _, id := retryDrop(t)
			s := chooseRetry(t, o, viaRelay)
			a.Len(o.drops, 1)
			switch tc {
			case "shutdown":
				a.NoError(o.shutdown())
			case "revoked":
				a.NoError(o.revoke(s.pin, s.before))
			case "fenced":
				o.book.mu.Lock()
				_ = o.fence(ErrPinChanged)
				o.book.mu.Unlock()
			}
			a.Empty(o.drops)
			_, d, err := o.rediscover(t.Context(), x, id, searchTransport, s, false)
			a.Error(err)
			a.Equal(retryStop, d.action)
		})
	}
}

func TestOwnedSearchTimeAndCancellationDuringInspection(t *testing.T) {
	for _, effect := range []string{"deadline", "cancel", "epoch", "disabled", "service change", "I/O failure", "earlier caller"} {
		t.Run(effect, func(t *testing.T) {
			a := require.New(t)
			o, _, x, _, id := retryDrop(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			end, ok := ctx.Deadline()
			a.True(ok)
			s := chooseRetry(t, o, viaRelay)
			epoch, disabled := make(chan struct{}), make(chan struct{})
			s.epoch, s.dial = epoch, disabled
			q, d, err := o.rediscover(ctx, x, id, searchTransport, s, false)
			a.NoError(err)
			p := o.port.(*testStatePort)
			cause := errors.New("publication failed")
			before := time.Now()
			var samples int
			p.after = func(*peerstate.Ledger) error {
				if effect == "I/O failure" {
					return cause
				}
				// policy after storage, then final decision sample.
				o.now = func() time.Time {
					samples++
					if samples == 2 {
						switch effect {
						case "deadline":
							return end
						case "cancel":
							cancel()
						case "epoch":
							close(epoch)
						case "disabled":
							close(disabled)
						}
					}
					return before
				}
				return nil
			}
			if effect == "service change" {
				s.deployment = freshKey(t).Identity()
			}
			at, next, err := q.claim(d.ticket, s)
			p.after = nil
			o.now = time.Now
			if effect == "earlier caller" {
				a.NoError(err)
				a.Equal(end, at)
				a.True(q.clock.phaseEnd.After(end))
				a.Zero(next)
				return
			}
			a.Error(err)
			a.True(at.IsZero())
			a.Equal(retryStop, next.action)
			if effect == "deadline" {
				a.ErrorIs(err, context.DeadlineExceeded)
			}
			if effect == "cancel" {
				a.ErrorIs(err, context.Canceled)
			}
			if effect == "I/O failure" {
				a.ErrorIs(err, cause)
				a.ErrorIs(err, ErrOwnerUnavailable)
			}
			a.Empty(o.held)
		})
	}
}
