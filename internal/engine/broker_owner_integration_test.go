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

func brokerOwner(t testing.TB) Owner {
	t.Helper()
	a := require.New(t)
	o, err := TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	return o
}

type wrappedPins struct{ peerpin.Owner }

func TestBrokerConcreteOwner(t *testing.T) {
	a := require.New(t)
	x, y := brokerOwner(t), brokerOwner(t)
	a.NoError(x.CheckBrokerOwner())
	a.Error(Owner{}.CheckBrokerOwner())
	for _, edit := range []func(*Owner){
		func(o *Owner) { o.Brokers = y.Brokers },
		func(o *Owner) { o.Key = y.Key },
		func(o *Owner) { o.Pins = y.Pins },
		func(o *Owner) { o.Ledger = y.Ledger },
		func(o *Owner) { o.Ledger = Ledger{} },
		func(o *Owner) { o.Closer = y.Closer },
		func(o *Owner) { o.Pins = wrappedPins{x.Pins} },
		func(o *Owner) { o.Pins = x.Brokers.store.pinsFor(peerpin.Contact{2}) },
	} {
		bad := x
		edit(&bad)
		a.Error(bad.CheckBrokerOwner())
	}
	l := activeBrokerTest(t, x.Brokers, 1, 1)
	issue := func(b Brokers) (BrokerOrder, error) {
		return b.IssueFor(l.owner, l.channel, l.service, uint64(time.Now().Unix()+60))
	}
	_, err := issue(y.Brokers)
	a.ErrorIs(err, ErrGrant)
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
	a.ErrorIs(x.CheckBrokerOwner(), ErrClosed)
	_, err = issue(x.Brokers)
	a.ErrorIs(err, ErrGrant)
}

func TestBrokerOriginalContact(t *testing.T) {
	a := require.New(t)
	o := brokerOwner(t)
	empty, err := o.Pins.Snapshot(t.Context())
	a.NoError(err)
	calls := 0
	inspect := func(*peerstate.Ledger) error { calls++; return nil }
	port := o.Ledger
	a.ErrorIs(port.InspectContact(empty, inspect), ErrClosed)
	a.NoError(port.Claim(o.Key, empty.Scope))
	a.NoError(port.InspectContact(empty, inspect))
	a.ErrorIs(port.Read(&empty, inspect), peerpin.ErrChanged)
	a.ErrorIs(port.Apply(&empty, inspect), peerpin.ErrChanged)
	candidate := syntheticPeer(t, 5)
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
