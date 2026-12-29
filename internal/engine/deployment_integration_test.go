//go:build kamune_v3_integration

package engine

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
)

// Race a local acceptance with another commit before the asynchronous
// worker obtains its wire ticket. No later revision can borrow approval.
func TestReviewedDeployment(t *testing.T) {
	a := require.New(t)
	o, err := TestMemory()
	a.NoError(err)
	defer func() { a.NoError(o.Close()) }()
	s := o.Brokers.store
	ctx := t.Context()
	ref := servicepin.Installation{1}
	rt := RelayTarget{Address: testTarget(t, serviceaddr.Relay).address,
		Installation: ref, Mode: relaywire.Create}
	bt := BrokerTarget{Address: testTarget(t, serviceaddr.Broker).address,
		Installation: ref, Role: Listen}
	until := uint64(time.Now().Unix() + 120)
	one, two, three := syntheticPeer(t, 14), syntheticPeer(t, 15), syntheticPeer(t, 16)
	before := serviceRead(t, s, ref, rt.Address.Key())
	rt.Review, err = o.ReviewService(before.Snapshot, one, false)
	a.NoError(err)
	first := serviceEdit(t, s, before, servicepin.Enroll, one)
	_, err = o.Relays().Issue(ctx, rt, one, until)
	a.ErrorIs(err, ErrServiceTrust)
	a.False(rt.Review.Committed())

	view := serviceRead(t, s, ref, bt.Address.Key())
	a.False(view.Associated())
	bt.Review, err = o.ReviewService(view.Snapshot, two, true)
	a.NoError(err)
	rt.Review, err = o.ReviewService(first.Snapshot, two, true)
	a.NoError(err)
	second := serviceEdit(t, s, first, servicepin.Replace, three)
	serviceEdit(t, s, second, servicepin.Replace, one)
	for range 2 {
		_, err = o.Relays().Issue(ctx, rt, two, until)
		a.ErrorIs(err, ErrServiceTrust)
		_, err = o.Brokers.Issue(ctx, bt, two)
		a.ErrorIs(err, ErrServiceTrust)
	}
	a.False(rt.Review.Committed())
	a.False(bt.Review.Committed())
	fresh := serviceRead(t, s, ref, bt.Address.Key())
	bt.Review, err = o.ReviewService(fresh.Snapshot, two, true)
	a.NoError(err)
	firstAttempt, err := o.Brokers.Issue(ctx, bt, two)
	a.NoError(err)
	firstAttempt.Cancel()
	_, err = o.Brokers.Issue(ctx, bt, two)
	a.ErrorIs(err, ErrServiceTrust)
	a.False(bt.Review.Committed())
	a.Empty(s.trust.pending)
}
