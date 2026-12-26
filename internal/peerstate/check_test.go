package peerstate

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIndependentChecks(t *testing.T) {
	a := require.New(t)
	r := confirmed(t)
	before := r.PairRevision
	first := arm(t, &r)
	second := arm(t, &r)
	third := arm(t, &r)
	a.True(r.Automatic(before))
	a.Equal([CheckLimit]uint64{1, 2, 3}, r.Markers)
	compare(t, &r, second, r.Generation, true, Agreement)
	a.Equal([CheckLimit]uint64{1, 3}, r.Markers)
	a.ErrorIs(r.Cancel(second), ErrStale)
	a.ErrorIs(r.Clear(Clearance{}), ErrStale)
	a.NoError(r.Cancel(first))
	a.Equal([CheckLimit]uint64{3}, r.Markers)
	a.True(r.Automatic(before))
	a.NoError(r.Cancel(third))
	a.Zero(r.Markers)
	a.Equal(before, r.PairRevision)
	// Neither cancellation nor an authenticated agreement can suspend.
	a.False(r.Blocked())
	// Concurrent staging of the same number never grants cross-ownership.
	other := r
	c := arm(t, &r)
	wrong := arm(t, &other)
	a.Equal(r.Markers, other.Markers)
	a.ErrorIs(r.Cancel(wrong), ErrStale)
	a.NoError(r.Cancel(c))
}

func TestDisagreementBeforeCancellation(t *testing.T) {
	a := require.New(t)
	for _, remote := range []Generation{{}, {2}} {
		for _, recheck := range []bool{false, true} {
			r := confirmed(t)
			old := r.PairRevision
			first := arm(t, &r)
			other := arm(t, &r)
			compare(t, &r, first, remote, recheck, Disagreement)
			a.True(r.Blocked())
			a.True(r.Suspended)
			a.False(r.Automatic(old))
			a.False(r.Automatic(r.PairRevision))
			a.Equal(old.Generation, r.Generation)
			a.True(r.Root == (Root{7}))
			a.Equal([CheckLimit]uint64{2}, r.Markers)
			a.ErrorIs(r.Cancel(first), ErrStale)
			before := r
			_, _, err := r.Compare(other, r.Generation, true)
			a.ErrorIs(err, ErrStale)
			a.True(before == r)
			a.NoError(r.Cancel(other))
			a.Zero(r.Markers)
			compare(t, &r, arm(t, &r), r.Generation, false, Restricted)
			a.True(r.Suspended)
			a.Zero(r.Markers)
		}
	}
}

func TestUnresolvedCheckAcrossRestarts(t *testing.T) {
	a := require.New(t)
	r := confirmed(t)
	first := arm(t, &r)
	failed := r
	compare(t, &failed, first, Generation{}, true, Disagreement)
	// The suspension write failed. Lose the live witness instead of
	// publishing a result or allowing cleanup to erase the marker.
	a.NoError(r.Lose(first))
	a.False(r.Suspended)
	a.True(r.Blocked())
	a.ErrorIs(r.Cancel(first), ErrStale)
	a.ErrorIs(r.Lose(first), ErrStale)
	saved := r
	for range 3 {
		r.Restart()
		a.True(saved == r)
		a.False(r.Automatic(r.PairRevision))
		a.ErrorIs(r.Cancel(first), ErrStale)
		_, _, err := r.Compare(first, r.Generation, true)
		a.ErrorIs(err, ErrStale)
	}
	// Agreement without approval and a clean timeout affect only
	// their own markers. Neither can restore eligibility.
	compare(t, &r, arm(t, &r), r.Generation, false, Restricted)
	a.NoError(r.Cancel(arm(t, &r)))
	a.Equal(saved.Markers, r.Markers)
	a.True(r.Blocked())
	fresh := arm(t, &r)
	grant := compare(t, &r, fresh, r.Generation, true, AwaitAttachment)
	a.True(r.Blocked())
	a.NoError(r.Cancel(fresh))
	a.ErrorIs(r.Clear(grant), ErrStale)
	a.Equal(saved.Markers, r.Markers)
	fresh = arm(t, &r)
	grant = compare(t, &r, fresh, r.Generation, true, AwaitAttachment)
	staged := r
	a.NoError(staged.Clear(grant))
	a.True(staged.Automatic(staged.PairRevision))
	a.False(staged.Automatic(r.PairRevision))
	a.False(r.Automatic(r.PairRevision))
	// The staged attachment failed. A crash leaves both checks orphaned.
	r.Restart()
	a.ErrorIs(r.Clear(grant), ErrStale)
	a.ErrorIs(r.Cancel(fresh), ErrStale)
	a.Equal([CheckLimit]uint64{1, 5}, r.Markers)
	c := arm(t, &r)
	grant = compare(t, &r, c, r.Generation, true, AwaitAttachment)
	a.NoError(r.Clear(grant))
	a.ErrorIs(r.Clear(grant), ErrStale)
	a.ErrorIs(r.Cancel(c), ErrStale)
	a.NoError(r.Validate())
	a.Zero(r.Markers)
	a.True(r.Automatic(r.PairRevision))
	a.False(r.Automatic(saved.PairRevision))
	a.True(saved.Root == r.Root)
	a.Equal(saved.Generation, r.Generation)
}

func TestClearanceNeedsUnchangedBlock(t *testing.T) {
	a := require.New(t)
	r := confirmed(t)
	compare(t, &r, arm(t, &r), Generation{}, false, Disagreement)
	recheck := arm(t, &r)
	grant := compare(t, &r, recheck, r.Generation, true, AwaitAttachment)
	_, _, err := r.Compare(recheck, r.Generation, true)
	a.ErrorIs(err, ErrStale)
	other := arm(t, &r)
	a.ErrorIs(r.Clear(grant), ErrClearance)
	a.True(r.Suspended)
	a.NoError(r.Lose(other))
	a.ErrorIs(r.Clear(grant), ErrClearance)
	a.True(r.Suspended)
	a.NoError(r.Cancel(recheck))
	a.Equal([CheckLimit]uint64{3}, r.Markers)
	recheck = arm(t, &r)
	grant = compare(t, &r, recheck, r.Generation, true, AwaitAttachment)
	compare(t, &r, arm(t, &r), Generation{55}, true, Disagreement)
	a.Equal(uint64(2), r.Authority)
	a.ErrorIs(r.Clear(grant), ErrClearance)
	a.True(r.Suspended)
	a.NoError(r.Cancel(recheck))
	a.Equal([CheckLimit]uint64{3}, r.Markers)
	grant = compare(t, &r, arm(t, &r), r.Generation, true, AwaitAttachment)
	a.NoError(r.Clear(grant))
	a.Equal(uint64(3), r.Authority)
	a.True(r.Automatic(r.PairRevision))
	a.True(r.Root == (Root{7}))
	a.Zero(r.Markers)
}

func TestMarkerLimit(t *testing.T) {
	a := require.New(t)
	r := confirmed(t)
	var all [CheckLimit]Check
	for i := range all {
		all[i] = arm(t, &r)
	}
	a.True(r.Automatic(r.PairRevision))
	before := r
	_, err := r.Arm(r.PairRevision)
	a.ErrorIs(err, ErrCheckLimit)
	a.True(before == r)
	a.NoError(r.Cancel(all[5]))
	last := arm(t, &r)
	a.Equal(uint64(CheckLimit+1), last.lease.attempt)
	a.Equal(uint64(CheckLimit+1), r.Markers[CheckLimit-1])
	r.Restart()
	a.NoError(r.Validate())
	a.True(r.Blocked())
	_, err = r.Arm(r.PairRevision)
	a.ErrorIs(err, ErrCheckLimit)
	a.NoError(r.Revoke(r.PairRevision))
	a.Zero(r.Markers)
	a.Zero(r.Root)
}
