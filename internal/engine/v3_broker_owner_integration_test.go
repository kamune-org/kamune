//go:build kamune_v3_integration

package engine

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func brokerOwnerV3(t testing.TB) V3TestOwner {
	t.Helper()
	a := require.New(t)
	o, err := V3TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	return o
}

type wrappedPinsV3 struct{ peerpin.Owner }

func TestV3BrokerConcreteOwner(t *testing.T) {
	a := require.New(t)
	x, y := brokerOwnerV3(t), brokerOwnerV3(t)
	a.NoError(x.CheckBrokerOwner())
	a.Error(V3TestOwner{}.CheckBrokerOwner())
	for _, edit := range []func(*V3TestOwner){
		func(o *V3TestOwner) { o.Brokers = y.Brokers },
		func(o *V3TestOwner) { o.Key = y.Key },
		func(o *V3TestOwner) { o.Pins = y.Pins },
		func(o *V3TestOwner) { o.Ledger = y.Ledger },
		func(o *V3TestOwner) { o.Ledger = V3TestLedger{} },
		func(o *V3TestOwner) { o.Closer = y.Closer },
		func(o *V3TestOwner) { o.Pins = wrappedPinsV3{x.Pins} },
		func(o *V3TestOwner) { o.Pins = x.Brokers.store.pinsFor(peerpin.Contact{2}) },
	} {
		bad := x
		edit(&bad)
		a.Error(bad.CheckBrokerOwner())
	}
	l := activeBrokerTestV3(t, x.Brokers, 1, 1)
	issue := func(b V3TestBrokers) (V3TestBrokerOrder, error) {
		return b.IssueFor(l.owner, l.channel, l.service, uint64(time.Now().Unix()+60))
	}
	_, err := issue(y.Brokers)
	a.ErrorIs(err, ErrV3Grant)
	one, err := issue(x.Brokers)
	a.NoError(err)
	defer one.Close()
	two, err := issue(x.Brokers)
	a.NoError(err)
	defer two.Close()
	ref, digest := one.Attempt()
	other, _ := two.Attempt()
	a.Zero(digest)
	a.NotZero(ref)
	a.False(ref == other)
	used, err := l.owner.Use(l.channel, l.service, one)
	a.NoError(err)
	defer used.Share.Discard()
	a.True(ref == used.Request.Attempt)
	a.NoError(x.Close())
	a.ErrorIs(x.CheckBrokerOwner(), ErrV3Closed)
	_, err = issue(x.Brokers)
	a.ErrorIs(err, ErrV3Grant)
}

func TestV3BrokerOriginalContact(t *testing.T) {
	a := require.New(t)
	o := brokerOwnerV3(t)
	empty, err := o.Pins.Snapshot(t.Context())
	a.NoError(err)
	calls := 0
	inspect := func(*peerstate.Ledger) error { calls++; return nil }
	port := o.Ledger
	a.ErrorIs(port.InspectContact(empty, inspect), ErrV3Closed)
	a.NoError(port.Claim(o.Key, empty.Scope))
	a.NoError(port.InspectContact(empty, inspect))
	a.ErrorIs(port.Read(&empty, inspect), peerpin.ErrChanged)
	a.ErrorIs(port.Apply(&empty, inspect), peerpin.ErrChanged)
	candidate := syntheticV3Peer(t, 5)
	for _, edit := range []func(*peerpin.Revision){
		func(p *peerpin.Revision) { p.Contact = peerpin.Contact{2} },
		func(p *peerpin.Revision) { p.Scope = peerpin.NewScope(o.Key) },
		func(p *peerpin.Revision) { p.Identity = candidate },
		func(p *peerpin.Revision) { p.Number++ },
	} {
		bad := empty
		edit(&bad)
		a.ErrorIs(port.InspectContact(bad, inspect), peerpin.ErrChanged)
	}
	var wg sync.WaitGroup
	var errs [2]error
	for i := range errs {
		wg.Go(func() { _, errs[i] = o.Pins.Commit(t.Context(), empty, candidate) })
	}
	wg.Wait()
	if errs[0] != nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	a.NoError(errs[0])
	a.ErrorIs(errs[1], peerpin.ErrChanged)
	a.ErrorIs(port.InspectContact(empty, inspect), peerpin.ErrChanged)
	a.Equal(1, calls)
	current, err := o.Pins.Snapshot(t.Context())
	a.NoError(err)
	a.Equal(candidate, current.Identity)
	a.NoError(port.InspectContact(current, inspect))
	a.NoError(port.Read(&current, inspect))
	a.Equal(3, calls)
}
