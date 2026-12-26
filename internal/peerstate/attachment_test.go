package peerstate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func reconnectAttempt(l *Ledger) Attachment {
	s := l.Sessions[firstID]
	return Attachment{
		Prior: Prior{Requested: firstID, Before: l.Peers[s.Remote].PairRevision, Owner: s.Owner},
		ID:    firstID, Received: s.Generation, Role: Dialer, Mode: ContinueOrNew, Result: Continued,
	}
}

func reserve(l *Ledger, c *Clock, atTime time.Duration, a Attachment) (Replacement, error) {
	var w Replacement
	err := l.Decide(c, at(atTime), func(d *Decision) error {
		var err error
		w, err = d.ReserveFallback(a)
		return err
	})
	if err != nil {
		w.Release()
		return Replacement{}, err
	}
	return w, nil
}

func TestSameIDAttachment(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	x := reconnectAttempt(l)
	_, err := attach(l, c, 0, x, offer(1))
	a.ErrorIs(err, ErrBusy)
	a.NoError(l.End(c, at(0), h, start, false))
	a.NoError(l.Decide(c, at(0), func(d *Decision) error {
		mode, err := d.Request(x.Prior)
		a.NoError(err)
		a.Equal(ContinueOrNew, mode)
		want, err := d.Respond(x.Prior, mode)
		a.NoError(err)
		a.Equal(Continued, want)
		return nil
	}))
	before := *l.Sessions[firstID]
	_, err = attach(l, c, time.Minute, x, nil)
	a.ErrorIs(err, ErrLoan)
	a.True(before == *l.Sessions[firstID])
	newOwner, err := attach(l, c, time.Hour, x, offer(9))
	a.NoError(err)
	s := l.Sessions[firstID]
	a.True(s.Owns(newOwner.Handle))
	a.False(s.Owns(h))
	a.Equal(before.Created, s.Created)
	a.Equal(start.Add(time.Hour).UnixNano(), s.Checkpoint.UTC())
	a.Equal(before.Owner+1, s.Owner)
	a.True(s.Pool == (Root{9}))
	a.Equal(Dialer, s.LastRole)
	a.ErrorIs(l.End(c, at(time.Hour), h, start, true), ErrOwner)
	a.NoError(l.End(c, at(time.Hour), newOwner.Handle, start.Add(time.Hour), false))
	_, err = attach(l, c, time.Hour, x, offer(3))
	a.ErrorIs(err, ErrOwner)
	x.Owner++
	x.Role = Listener
	x.Mode = ContinueOnly
	_, err = attach(l, c, time.Hour, x, offer(3))
	a.NoError(err)
	a.Equal(Listener, l.Sessions[firstID].LastRole)
	a.True(l.Sessions[firstID].Pool == (Root{3}))
}

func TestAttachmentRejections(t *testing.T) {
	l, c, h := testLedger(t)
	require.New(t).NoError(l.End(c, at(0), h, start, false))
	for name, change := range map[string]func(*Attachment){
		"version":              func(x *Attachment) { x.Before.Version = 2 },
		"wrong mode":           func(x *Attachment) { x.Mode = 0 },
		"identity":             func(x *Attachment) { x.Before.Remote = x.Before.Local },
		"revision":             func(x *Attachment) { x.Before.Number++ },
		"authority":            func(x *Attachment) { x.Before.Authority++ },
		"owner":                func(x *Attachment) { x.Owner++ },
		"unknown prior":        func(x *Attachment) { x.Requested = nextID },
		"missing prior":        func(x *Attachment) { x.Requested = "" },
		"changed ID":           func(x *Attachment) { x.ID = nextID },
		"empty ID":             func(x *Attachment) { x.ID = "" },
		"generation":           func(x *Attachment) { x.Received[0]++ },
		"role":                 func(x *Attachment) { x.Role = 0 },
		"recovery outcome":     func(x *Attachment) { x.Result = RecoverySession },
		"unexpected recovery":  func(x *Attachment) { x.ApprovedRecovery = true },
		"new with prior":       func(x *Attachment) { x.Mode = Fresh; x.Result = NewSession },
		"fallback collision":   func(x *Attachment) { x.Result = NewSession },
		"unexpected witness":   func(x *Attachment) { x.Pending.private = new(replacement) },
		"unexpected clearance": func(x *Attachment) { x.Clearance.lease = new(checkLease) },
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			x := reconnectAttempt(l)
			change(&x)
			before := *l.Sessions[firstID]
			_, err := attach(l, c, 0, x, func(func([]byte) error) error {
				t.Fatal("requested exporter on rejected attachment")
				return nil
			})
			a.Error(err)
			a.True(before == *l.Sessions[firstID])
			a.Len(l.Sessions, 1)
		})
	}
}

func TestListenerFallbackCommitPoints(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	a.NoError(l.End(c, at(0), h, start, false))
	x := reconnectAttempt(l)
	x.Role, x.Mode, x.Result, x.ID = Listener, Fallback, NewSession, nextID
	_, err := attach(l, c, 0, x, offer(3))
	a.ErrorIs(err, ErrReplaced)
	w, err := reserve(l, c, 0, x)
	a.NoError(err)
	x.Pending = w
	s := l.Sessions[firstID]
	a.Equal(nextID, s.ReplacedBy)
	a.True(s.Pool == (Root{}))
	a.Nil(l.Sessions[nextID])
	a.ErrorIs(l.Decide(c, at(0), func(d *Decision) error { return d.Retry(x.Prior, w) }), ErrBusy)
	_, err = attach(l, c, 0, x, nil)
	a.ErrorIs(err, ErrLoan)
	a.Equal(nextID, l.Sessions[firstID].ReplacedBy)
	a.Nil(l.Sessions[nextID])
	a.ErrorIs(l.Decide(c, at(0), func(d *Decision) error { return d.Retry(x.Prior, w) }), ErrReplaced)
	_, err = attach(l, c, 0, x, offer(4))
	a.ErrorIs(err, ErrReplaced)
}

func TestListenerMaterializesOnlyReservedID(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	a.NoError(l.End(c, at(0), h, start, false))
	for i := range SessionLimit - 2 {
		copy := *l.Sessions[firstID]
		copy.ID = testID(i)
		l.Sessions[copy.ID] = &copy
	}
	x := reconnectAttempt(l)
	x.Role, x.Mode, x.Result, x.ID = Listener, Fallback, NewSession, nextID
	w, err := reserve(l, c, 0, x)
	a.NoError(err)
	x.Pending = w
	a.Len(l.Occupied(), SessionLimit)
	// An unrelated New may neither take B nor overbook this owner.
	other := Attachment{Prior: Prior{Before: x.Before}, ID: nextID, Mode: Fresh, Role: Dialer, Result: NewSession, Received: x.Received}
	_, err = attach(l, c, 0, other, offer(7))
	a.ErrorIs(err, ErrBusy)
	other.ID = testID(SessionLimit + 1)
	_, err = attach(l, c, 0, other, offer(7))
	a.ErrorIs(err, ErrCapacity)
	attached, err := attach(l, c, time.Minute, x, offer(7))
	a.NoError(err)
	a.Len(l.Sessions, SessionLimit)
	a.True(l.Sessions[nextID].Owns(attached.Handle))
	a.True(l.Sessions[nextID].Pool == (Root{7}))
	a.ErrorIs(l.Decide(c, at(time.Minute), func(d *Decision) error { return d.Retry(x.Prior, w) }), ErrBusy)
	a.NoError(l.End(c, at(time.Minute), attached.Handle, start.Add(time.Minute), false))
	a.ErrorIs(l.Decide(c, at(time.Minute), func(d *Decision) error { return d.Retry(x.Prior, w) }), ErrReplaced)
}

func TestDialerFallbackIsAtomic(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	a.NoError(l.End(c, at(0), h, start, false))
	x := reconnectAttempt(l)
	x.ID, x.Result = nextID, NewSession
	_, err := reserve(l, c, 0, x)
	a.ErrorIs(err, ErrEligibility)
	_, err = attach(l, c, 0, x, nil)
	a.ErrorIs(err, ErrLoan)
	a.True(l.Sessions[firstID].Pool == (Root{4}))
	a.Empty(l.Sessions[firstID].ReplacedBy)
	a.Nil(l.Sessions[nextID])
	got, err := attach(l, c, time.Minute, x, offer(7))
	a.NoError(err)
	a.True(l.Sessions[firstID].Pool == (Root{}))
	a.Equal(nextID, l.Sessions[firstID].ReplacedBy)
	a.True(l.Sessions[nextID].Pool == (Root{7}))
	a.True(l.Sessions[nextID].Owns(got.Handle))
	a.Equal(start.Add(time.Minute).UnixNano(), l.Sessions[nextID].Created.UTC())
	a.ErrorIs(l.Decide(c, at(time.Minute), func(d *Decision) error { return d.Retry(x.Prior, got.Replacement) }), ErrBusy)
}

func TestReplacementCannotChangeIntent(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	a.NoError(l.End(c, at(0), h, start, false))
	x := reconnectAttempt(l)
	x.Role, x.Mode, x.Result, x.ID = Listener, Fallback, NewSession, nextID
	for name, change := range map[string]func(*Attachment){
		"role":        func(a *Attachment) { a.Role = Dialer },
		"mode":        func(a *Attachment) { a.Mode = ContinueOrNew },
		"destination": func(a *Attachment) { a.ID = testID(99) },
		"owner":       func(a *Attachment) { a.Owner++ },
		"missing":     func(a *Attachment) { a.Pending = Replacement{} },
		"policy":      func(a *Attachment) { a.DenyFallback = true },
		"revision":    func(a *Attachment) { a.Before.Authority++ },
	} {
		t.Run(name, func(t *testing.T) {
			copy := l.Clone()
			defer copy.Discard()
			a := require.New(t)
			w, err := reserve(copy, c, 0, x)
			a.NoError(err)
			defer w.Release()
			changed := x
			changed.Pending = w
			change(&changed)
			_, err = attach(copy, c, 0, changed, offer(3))
			a.Error(err)
			a.Len(copy.Sessions, 1)
			a.Equal(nextID, copy.Sessions[firstID].ReplacedBy)
		})
	}
}

func TestListenerDecisionAtIdleDeadline(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	a.NoError(l.End(c, at(0), h, start, false))
	x := reconnectAttempt(l)
	x.Role, x.Result, x.ID = Listener, NewSession, nextID
	_, err := reserve(l, c, IdleLimit-1, x)
	a.ErrorIs(err, ErrEligibility)
	a.True(l.Sessions[firstID].Pool != (Root{}))
	w, err := reserve(l, c, IdleLimit, x)
	a.NoError(err)
	defer w.Release()
	a.True(l.Sessions[firstID].Pool == (Root{}))
	a.Equal(nextID, l.Sessions[firstID].ReplacedBy)
}
