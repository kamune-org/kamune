//go:build darwin || linux || windows

package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Keep a policy refusal separate from committing elapsed time, even
// when the business operation fails during its last staging step.
func timedV3Test(t *testing.T, s *v3Store, pin peerpin.Revision, c *peerstate.Clock, when time.Duration, fn func(*peerstate.Decision) error) error {
	t.Helper()
	var decision error
	err := editV3Test(context.WithoutCancel(t.Context()), s, pin, func(l *peerstate.Ledger) error {
		decision = l.Decide(c, func() time.Time { return v3TestStart.Add(when) }, fn)
		return nil
	})
	if err != nil {
		return err
	}
	return decision
}

func TestV3AtomicPairAndSession(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "success"
		if fail {
			name = "abort during pool installation"
		}
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			s, path, pass := testV3Writer(t)
			pin := enrollV3Test(t, s, 2)
			c, err := peerstate.NewClock(v3TestStart, 0)
			a.NoError(err)
			before := peerstate.PairRevision{PairID: peerstate.PairID{
				Local: s.key.Identity(), Remote: pin.Identity, Version: 3,
			}}
			intent := peerstate.Attachment{
				Prior: peerstate.Prior{Before: before}, ID: v3TestID(2), Role: peerstate.Listener,
				Mode: peerstate.Fresh, Result: peerstate.NewSession,
			}
			var live peerstate.Attached
			a.NoError(timedV3Test(t, s, pin, c, 0, func(d *peerstate.Decision) error {
				var err error
				live, err = d.Attach(intent, nil)
				return err
			}))
			secret, pool := peerstate.Root{4}, peerstate.Root{9}
			confirmation := peerstate.Confirmation{
				Before: before, Selected: live.Handle, Next: peerstate.Generation{6}, Secret: secret[:],
			}
			abort := errors.New("pool write failed")
			err = timedV3Test(t, s, pin, c, time.Minute, func(d *peerstate.Decision) error {
				_, err := d.Confirm(confirmation, func(stage func([]byte) error) error {
					if err := stage(pool[:]); err != nil {
						return err
					}
					if fail {
						return abort
					}
					return nil
				})
				return err
			})
			if fail {
				a.ErrorIs(err, abort)
			} else {
				a.NoError(err)
			}
			a.True(s.ledger.Sessions[intent.ID].Owns(live.Handle))
			a.NoError(s.Close())
			next, err := reopenV3(path, pass)
			a.NoError(err)
			defer func() { a.NoError(next.Close()) }()
			pair := next.ledger.Peers[pin.Identity]
			chat := next.ledger.Sessions[intent.ID]
			a.Equal(v3TestStart.Add(time.Minute).UnixNano(), next.ledger.Floor)
			a.Equal(v3TestStart.UnixNano(), chat.Created.UTC())
			a.Equal(v3TestStart.UnixNano(), chat.Checkpoint.UTC())
			a.Equal(peerstate.Unclean, chat.State)
			a.False(chat.Owns(live.Handle))
			if fail {
				a.Zero(pair.Generation)
				a.Zero(chat.Generation)
				a.True(pair.Root == (peerstate.Root{}))
				a.True(chat.Pool == (peerstate.Root{}))
			} else {
				a.Equal(confirmation.Next, pair.Generation)
				a.Equal(pair.Generation, chat.Generation)
				a.True(pair.Root == secret)
				a.True(chat.Pool == pool)
			}
		})
	}
}

func TestV3PreSendFallbackSurvivesRestart(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	pin := enrollV3Test(t, s, 4)
	c, err := peerstate.NewClock(v3TestStart, 0)
	a.NoError(err)
	now, err := c.Observe(v3TestStart)
	a.NoError(err)
	var intent peerstate.Attachment
	a.NoError(editV3Test(t.Context(), s, pin, func(l *peerstate.Ledger) error {
		r, err := v3TestPair(l, pin)
		if err != nil {
			return err
		}
		h, err := v3TestSession(l, r, 1, now)
		if err != nil {
			return err
		}
		intent = peerstate.Attachment{
			Prior: peerstate.Prior{Before: r.PairRevision, Requested: v3TestID(1), Owner: 1},
			ID:    v3TestID(2), Role: peerstate.Listener, Received: r.Generation, Mode: peerstate.Fallback, Result: peerstate.NewSession,
		}
		return l.End(c, func() time.Time { return v3TestStart }, h, v3TestStart, false)
	}))
	var pending peerstate.Replacement
	a.NoError(timedV3Test(t, s, pin, c, time.Minute, func(d *peerstate.Decision) error {
		var err error
		pending, err = d.ReserveFallback(intent)
		return err
	}))
	// No successful Confirm. Even a stale copy of the volatile witness
	// cannot turn the reserved destination into a session after restart.
	a.NoError(s.Close())
	next, err := reopenV3(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	old := next.ledger.Sessions[intent.Requested]
	a.Equal(intent.ID, old.ReplacedBy)
	a.True(old.Pool == (peerstate.Root{}))
	a.Nil(next.ledger.Sessions[intent.ID])
	nextClock, err := peerstate.NewClock(v3TestStart.Add(2*time.Minute), next.ledger.Floor)
	a.NoError(err)
	current := pinSnapshot(t, next.pinsFor(pin.Contact))
	a.ErrorIs(timedV3Test(t, next, current, nextClock, 2*time.Minute, func(d *peerstate.Decision) error {
		return d.Retry(intent.Prior, pending)
	}), peerstate.ErrReplaced)
	intent.Pending = pending
	a.ErrorIs(timedV3Test(t, next, current, nextClock, 2*time.Minute, func(d *peerstate.Decision) error {
		_, err := d.Attach(intent, nil)
		return err
	}), peerstate.ErrReplaced)
	a.Nil(next.ledger.Sessions[intent.ID])
}
