package peerstate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T, l *Ledger, c *Clock, elapsed time.Duration, x Attachment) error {
	t.Helper()
	return l.Decide(c, at(elapsed), func(d *Decision) error {
		w, err := d.Prepare(x)
		require.New(t).Zero(w)
		return err
	})
}

func TestPrepareDoesNotPublishClearance(t *testing.T) {
	a := require.New(t)
	l, c, _ := testLedger(t)
	r := l.Peers[l.Sessions[firstID].Remote]
	compare(t, r, arm(t, r), Generation{}, true, Disagreement)
	grant := compare(t, r, arm(t, r), r.Generation, true, AwaitAttachment)
	x := Attachment{Prior: Prior{Before: r.PairRevision}, Role: Listener, ID: nextID,
		Mode: Fresh, Result: NewSession, Received: r.Generation}
	a.ErrorIs(prepare(t, l, c, 0, x), ErrEligibility)
	x.Clearance = grant
	before := *r
	a.NoError(prepare(t, l, c, 0, x))
	a.True(before == *l.Peers[before.Remote])
	a.Nil(l.Sessions[nextID])
	other := arm(t, l.Peers[before.Remote])
	a.ErrorIs(prepare(t, l, c, 0, x), ErrClearance)
	_, err := attach(l, c, 0, x, offer(1))
	a.ErrorIs(err, ErrClearance)
	a.True(l.Peers[before.Remote].Blocked())
	a.NoError(l.Peers[before.Remote].Cancel(other))
	a.NoError(prepare(t, l, c, 0, x))
	a.True(l.Peers[before.Remote].Blocked())
	_, err = attach(l, c, 0, x, offer(1))
	a.NoError(err)
	a.False(l.Peers[before.Remote].Blocked())
}

func TestPrepareChecksContinuationAtWrite(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	x := reconnectAttempt(l)
	a.ErrorIs(prepare(t, l, c, 0, x), ErrSession)
	x.Role = Listener
	a.ErrorIs(prepare(t, l, c, 0, x), ErrBusy)
	a.NoError(l.End(c, at(0), h, start, false))
	for _, change := range []func(*Attachment){
		func(x *Attachment) { x.ID = "" },
		func(x *Attachment) { x.ID = nextID },
		func(x *Attachment) { x.Result = RecoverySession },
		func(x *Attachment) { x.Owner++ },
		func(x *Attachment) { x.Before.Authority++ },
		func(x *Attachment) { x.Received = Generation{} },
		func(x *Attachment) { x.ApprovedRecovery = true },
		func(x *Attachment) { x.Pending.private = new(replacement) },
		func(x *Attachment) { x.Clearance.lease = new(checkLease) },
	} {
		y := x
		change(&y)
		a.Error(prepare(t, l, c, 0, y))
	}
	prior := *l.Sessions[firstID]
	a.NoError(prepare(t, l, c, IdleLimit-1, x))
	a.True(prior == *l.Sessions[firstID])
	a.ErrorIs(prepare(t, l, c, IdleLimit, x), ErrEligibility)
	_, err := attach(l, c, IdleLimit, x, offer(2))
	a.ErrorIs(err, ErrEligibility)
	a.Empty(l.Sessions[firstID].ReplacedBy)
	a.True(l.Sessions[firstID].Pool == (Root{}))
}
