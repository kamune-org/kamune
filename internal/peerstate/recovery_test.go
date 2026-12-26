package peerstate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClearanceCommitsOnlyWithAttachment(t *testing.T) {
	a := require.New(t)
	l, c, _ := testLedger(t)
	r := l.Peers[l.Sessions[firstID].Remote]
	old := r.PairRevision
	compare(t, r, arm(t, r), Generation{}, true, Disagreement)
	a.NoError(r.Lose(arm(t, r)))
	recheck := arm(t, r)
	grant := compare(t, r, recheck, r.Generation, true, AwaitAttachment)
	x := Attachment{Prior: Prior{Before: r.PairRevision}, Role: Dialer, ID: nextID,
		Mode: Fresh, Result: NewSession, Received: r.Generation}
	_, err := attach(l, c, 0, x, offer(9))
	a.ErrorIs(err, ErrEligibility)
	x.Clearance = grant
	_, err = attach(l, c, 0, x, nil)
	a.ErrorIs(err, ErrLoan)
	a.True(r.Suspended)
	a.True(r.Blocked())
	a.Equal([CheckLimit]uint64{2, 3}, r.Markers)
	a.Nil(l.Sessions[nextID])
	bad := x
	bad.Received = Generation{}
	_, err = attach(l, c, 0, bad, offer(9))
	a.ErrorIs(err, ErrEligibility)
	a.True(r.Blocked())
	before := r.PairRevision
	got, err := attach(l, c, time.Minute, x, offer(9))
	a.NoError(err)
	r = l.Peers[old.Remote]
	a.True(l.Sessions[nextID].Owns(got.Handle))
	a.True(l.Sessions[nextID].Pool == (Root{9}))
	a.True(l.Sessions[firstID].Pool == (Root{4}))
	a.False(r.Automatic(old))
	a.False(r.Automatic(before))
	a.True(r.Automatic(r.PairRevision))
	a.Zero(r.Markers)
	a.False(r.Suspended)
	a.Equal(old.Generation, r.Generation)
	a.ErrorIs(r.Cancel(recheck), ErrStale)
	a.NoError(l.Validate())
}

func TestRecoveryWithLocalRecord(t *testing.T) {
	for _, remote := range []Generation{{}, {8}} {
		for _, retired := range []bool{false, true} {
			a := require.New(t)
			l, c, h := testLedger(t)
			r := l.Peers[l.Sessions[firstID].Remote]
			original := r.PairRevision
			x := Attachment{Prior: Prior{Before: r.PairRevision}, Role: Listener, ID: nextID,
				Mode: Recovery, Result: RecoverySession, Received: remote, ApprovedRecovery: true}
			_, err := attach(l, c, 0, x, nil)
			a.ErrorIs(err, ErrEligibility)
			compare(t, r, arm(t, r), remote, true, Disagreement)
			_, err = attach(l, c, 0, x, nil)
			a.ErrorIs(err, ErrStale)
			x.Before = r.PairRevision
			bad := x
			bad.ApprovedRecovery = false
			_, err = attach(l, c, 0, bad, nil)
			a.ErrorIs(err, ErrEligibility)
			bad = x
			bad.Received = original.Generation
			_, err = attach(l, c, 0, bad, nil)
			a.ErrorIs(err, ErrEligibility)
			_, err = attach(l, c, 0, x, offer(5))
			a.ErrorIs(err, ErrLoan)
			got, err := attach(l, c, 0, x, nil)
			a.NoError(err)
			a.True(l.Sessions[nextID].Owns(got.Handle))
			a.Zero(l.Sessions[nextID].Generation)
			a.True(l.Sessions[nextID].Pool == (Root{}))
			a.True(l.Peers[original.Remote].Suspended)
			a.True(l.Sessions[firstID].Pool == (Root{4}))
			a.NoError(l.Refresh(c, at(time.Minute), h))
			p := Confirmation{Before: x.Before, Remote: remote, Selected: got.Handle,
				Secret: makeRoot(9), Next: Generation{3}}
			_, err = confirm(l, c, time.Minute, p, nil)
			a.ErrorIs(err, ErrLoan)
			a.Equal(original.Generation, l.Peers[original.Remote].Generation)
			a.True(l.Sessions[firstID].Pool == (Root{4}))
			a.False(l.Sessions[firstID].Invalidated)
			p.Retired = retired
			ok, err := confirm(l, c, time.Minute, p, offer(8))
			a.NoError(err)
			a.Equal(!retired, ok)
			r = l.Peers[original.Remote]
			a.True(r.Automatic(r.PairRevision))
			a.True(r.Root == (Root{9}))
			a.Equal(p.Next, r.Generation)
			if retired {
				a.Zero(l.Sessions[nextID].Generation)
				a.True(l.Sessions[nextID].Pool == (Root{}))
			} else {
				a.Equal(p.Next, l.Sessions[nextID].Generation)
				a.True(l.Sessions[nextID].Pool == (Root{8}))
			}
			old := l.Sessions[firstID]
			a.True(old.Invalidated)
			a.True(old.Pool == (Root{}))
			a.Equal(original.Generation, old.Generation)
			a.True(old.Owns(h))
			a.NoError(l.Refresh(c, at(2*time.Minute), h))
			a.NoError(l.End(c, at(2*time.Minute), h, start.Add(2*time.Minute), false))
			prior := Prior{Before: r.PairRevision, Requested: firstID, Owner: old.Owner}
			a.ErrorIs(l.Decide(c, at(2*time.Minute), func(d *Decision) error {
				_, err := d.Respond(prior, Fallback)
				return err
			}), ErrOwner)
			a.ErrorIs(l.CheckGeneration(r.PairID, original.Generation, remote), ErrGeneration)
			a.NoError(l.Validate())
		}
	}
}

func TestRecoveryWithNoLocalRecord(t *testing.T) {
	a := require.New(t)
	b := testBinding(t)
	l := NewLedger(b.Local)
	defer l.Discard()
	c := testClock(t)
	x := Attachment{Prior: Prior{Before: PairRevision{PairID: b.Pair()}},
		ID: firstID, Role: Dialer, Mode: Recovery, Result: RecoverySession,
		ApprovedRecovery: true, Received: Generation{7}}
	got, err := attach(l, c, 0, x, nil)
	a.NoError(err)
	a.True(l.Sessions[firstID].Owns(got.Handle))
	a.Zero(l.Sessions[firstID].Generation)
	a.False(l.Peers[b.Remote].Suspended)
	p := Confirmation{Before: x.Before, Remote: x.Received, Selected: got.Handle, Secret: makeRoot(1), Next: x.Received}
	_, err = confirm(l, c, 0, p, offer(9))
	a.ErrorIs(err, ErrGeneration)
	p.Next = Generation{5}
	ok, err := confirm(l, c, 0, p, offer(9))
	a.NoError(err)
	a.True(ok)
	a.Equal(p.Next, l.Peers[b.Remote].Generation)
	a.True(l.Sessions[firstID].Pool == (Root{9}))
	a.NoError(l.Validate())
}
