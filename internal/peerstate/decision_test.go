package peerstate

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func at(d time.Duration) func() time.Time {
	return func() time.Time { return start.Add(d) }
}

func TestClockMaintenanceSurvivesRefusal(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	a.NoError(l.End(c, at(0), h, start, false))
	s := l.Sessions[firstID]
	r := l.Peers[s.Remote]
	prior := Prior{Before: r.PairRevision, Requested: firstID, Owner: s.Owner}
	denied := errors.New("denied")
	err := l.Decide(c, at(IdleLimit), func(d *Decision) error {
		mode, err := d.Request(prior)
		a.NoError(err)
		a.Equal(Fallback, mode)
		// No business effect may survive a refusal.
		delete(d.ledger.Sessions, firstID)
		return denied
	})
	a.ErrorIs(err, denied)
	a.Equal(start.Add(IdleLimit).UnixNano(), l.Floor)
	a.True(l.Sessions[firstID].Pool == (Root{}))
	a.Equal(Detached, l.Sessions[firstID].State)
	a.Equal(start.UnixNano(), l.Sessions[firstID].Ended.UTC())
	a.True(r.Automatic(r.PairRevision))
	// An ordinary store validation cannot undo a detected rollback.
	a.ErrorIs(l.Decide(c, at(IdleLimit-1), nil), ErrTime)
	a.True(l.Uncertain)
	next, err := NewClock(start.Add(2*IdleLimit), l.Floor)
	a.NoError(err)
	a.ErrorIs(l.Decide(next, at(2*IdleLimit), func(*Decision) error {
		t.Fatal("operation after uncertain time")
		return nil
	}), ErrTime)
	a.Equal(start.Add(IdleLimit).UnixNano(), l.Floor)
	a.NoError(l.Revoke(r.PairRevision))
	a.True(l.Sessions[firstID].Invalidated)
	a.NoError(l.Validate())
}

func TestRefreshAndEndEvidence(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	s := l.Sessions[firstID]
	notCalled := func() time.Time {
		t.Fatal("stale callback consulted time")
		return start
	}
	a.ErrorIs(l.Refresh(c, notCalled, Handle{}), ErrOwner)
	a.ErrorIs(l.End(c, notCalled, Handle{}, start, true), ErrOwner)
	a.NoError(l.Refresh(c, at(CheckInterval), h))
	a.Equal(start.Add(CheckInterval).UnixNano(), s.Checkpoint.UTC())
	// A long cleanup delay does not move idle expiry forward.
	end := start.Add(time.Hour)
	a.NoError(l.End(c, at(IdleLimit+time.Hour), h, end, false))
	a.Equal(end.UnixNano(), s.Ended.UTC())
	a.Equal(Detached, s.State)
	a.True(s.Pool == (Root{}))
	a.ErrorIs(l.End(c, notCalled, h, start, true), ErrOwner)
	a.ErrorIs(l.Refresh(c, notCalled, h), ErrOwner)
	a.False(l.Uncertain)
	a.NoError(l.Validate())
}

func TestDetachClockFaults(t *testing.T) {
	for _, closed := range []bool{false, true} {
		for _, fault := range []time.Time{{}, start, start.Add(3 * time.Hour)} {
			a := require.New(t)
			l, c, h := testLedger(t)
			a.NoError(l.Refresh(c, at(time.Hour), h))
			a.ErrorIs(l.End(c, at(2*time.Hour), h, fault, closed), ErrTime)
			a.True(l.Uncertain)
			s := l.Sessions[firstID]
			a.False(s.Owns(h))
			a.Zero(s.Ended)
			if closed {
				a.Equal(Closed, s.State)
				a.True(s.Pool == (Root{}))
			} else {
				a.Equal(Unclean, s.State)
			}
			a.NoError(l.Validate())
		}
	}
	a := require.New(t)
	l, c, h := testLedger(t)
	a.ErrorIs(l.Refresh(c, at(-1), h), ErrTime)
	a.True(l.Uncertain)
	a.ErrorIs(l.End(c, at(time.Second), h, start, true), ErrTime)
	a.Equal(Closed, l.Sessions[firstID].State)
	a.NoError(l.Validate())
}

func TestCrashPoolExpiry(t *testing.T) {
	a := require.New(t)
	l, _, _ := testLedger(t)
	l.Restart()
	c, err := NewClock(start.Add(IdleLimit), l.Floor)
	a.NoError(err)
	entry := l.Sessions[firstID]
	p := Prior{Before: l.Peers[entry.Remote].PairRevision, Requested: firstID, Owner: entry.Owner}
	a.ErrorIs(l.Decide(c, at(IdleLimit), func(d *Decision) error {
		_, err := d.Request(p)
		return err
	}), ErrUnknownEnd)
	a.False(l.Uncertain)
	a.True(entry.Pool != (Root{}))
	a.NoError(l.Decide(c, at(AgeLimit), nil))
	a.True(entry.Pool == (Root{}))
	a.NoError(l.Validate())
}

func TestLivePoolExpiryAndSuspension(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	s := l.Sessions[firstID]
	r := l.Peers[s.Remote]
	compare(t, r, arm(t, r), Generation{}, true, Disagreement)
	a.NoError(l.Refresh(c, at(2*IdleLimit), h))
	a.True(s.Owns(h))
	a.True(s.Pool != (Root{}))
	a.NoError(l.Refresh(c, at(AgeLimit), h))
	a.True(s.Pool == (Root{}))
	a.True(s.Owns(h))
	a.True(r.Suspended)
	a.NoError(l.End(c, at(AgeLimit), h, start.Add(AgeLimit), false))
	a.Equal(Detached, s.State)
	a.NoError(l.Validate())
}

func TestRevocationAtCapacityAndWithoutClock(t *testing.T) {
	a := require.New(t)
	l, _, h := testLedger(t)
	s := l.Sessions[firstID]
	p := l.Peers[s.Remote]
	for range CheckLimit {
		arm(t, p)
	}
	for i := range SessionLimit - 1 {
		copy := *s
		copy.ID = testID(i)
		if i%2 == 0 {
			copy.Generation = Generation{}
			copy.Pool = Root{}
		}
		l.Sessions[copy.ID] = &copy
	}
	l.Uncertain = true
	before := p.PairRevision
	a.NoError(l.Revoke(before))
	a.True(l.Uncertain)
	a.Equal(before.Number+1, p.Number)
	a.Zero(p.Generation)
	a.Zero(p.Markers)
	a.False(s.Owns(h))
	for _, chat := range l.Sessions {
		a.True(chat.Invalidated)
		a.Equal(Closed, chat.State)
		a.True(chat.Pool == (Root{}))
	}
	a.NoError(l.Validate())
	a.ErrorIs(l.Revoke(before), ErrStale)
	wrong := before
	wrong.Remote = wrong.Local
	a.ErrorIs(l.Revoke(wrong), ErrPair)
}
