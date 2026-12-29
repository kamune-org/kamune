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
func TestV3ReviewedDeployment(t *testing.T) {
	a := require.New(t)
	o, err := V3TestMemory()
	a.NoError(err)
	defer func() { a.NoError(o.Close()) }()
	s := o.Brokers.store
	ctx := t.Context()
	ref := servicepin.Installation{1}
	rt := V3TestRelayTarget{Address: targetV3(t, serviceaddr.Relay).address,
		Installation: ref, Mode: relaywire.Create}
	bt := V3TestBrokerTarget{Address: targetV3(t, serviceaddr.Broker).address,
		Installation: ref, Role: V3TestListen}
	until := uint64(time.Now().Unix() + 120)
	one, two, three := syntheticV3Peer(t, 14), syntheticV3Peer(t, 15), syntheticV3Peer(t, 16)
	before := serviceReadV3(t, s, ref, rt.Address.Key())
	rt.Review, err = o.ReviewService(before.Snapshot, one, false)
	a.NoError(err)
	first := serviceEditV3(t, s, before, servicepin.Enroll, one)
	_, err = o.Relays().Issue(ctx, rt, one, until)
	a.ErrorIs(err, ErrV3ServiceTrust)
	a.False(rt.Review.Committed())

	view := serviceReadV3(t, s, ref, bt.Address.Key())
	a.False(view.Associated())
	bt.Review, err = o.ReviewService(view.Snapshot, two, true)
	a.NoError(err)
	rt.Review, err = o.ReviewService(first.Snapshot, two, true)
	a.NoError(err)
	second := serviceEditV3(t, s, first, servicepin.Replace, three)
	serviceEditV3(t, s, second, servicepin.Replace, one)
	for range 2 {
		_, err = o.Relays().Issue(ctx, rt, two, until)
		a.ErrorIs(err, ErrV3ServiceTrust)
		_, err = o.Brokers.Issue(ctx, bt, two)
		a.ErrorIs(err, ErrV3ServiceTrust)
	}
	a.False(rt.Review.Committed())
	a.False(bt.Review.Committed())
	fresh := serviceReadV3(t, s, ref, bt.Address.Key())
	bt.Review, err = o.ReviewService(fresh.Snapshot, two, true)
	a.NoError(err)
	firstAttempt, err := o.Brokers.Issue(ctx, bt, two)
	a.NoError(err)
	firstAttempt.Cancel()
	_, err = o.Brokers.Issue(ctx, bt, two)
	a.ErrorIs(err, ErrV3ServiceTrust)
	a.False(bt.Review.Committed())
	a.Empty(s.trust.pending)
}
