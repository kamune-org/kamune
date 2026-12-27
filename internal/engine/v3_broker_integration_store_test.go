//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestV3BrokerSealedSocketLoss(t *testing.T) {
	for _, after := range []bool{false, true} {
		a := require.New(t)
		s, path, pass := testV3Writer(t)
		b := V3TestBrokers{store: s}
		goal, route := brokerTestPath(t)
		id := syntheticV3Peer(t, 16)
		lost := make(chan struct{})
		setup, err := b.Begin(t.Context(), goal, id)
		a.NoError(err)
		c, ch := brokerTestProof(t, setup, route, lost, id)
		n, _ := readV3Table(t, s)
		tx := pinTransaction{v3Database: s.db}
		if after {
			tx.after = func() { close(lost) }
		} else {
			tx.before = func() { close(lost) }
		}
		s.db = tx
		g, err := c.Ready(ch)
		a.ErrorIs(err, ErrV3Request)
		a.Zero(g)
		a.Empty(s.trust.pending)
		a.Empty(s.trust.live)
		current, _ := readV3Table(t, s)
		if after {
			a.Equal(n+1, current)
		} else {
			a.Equal(n, current)
		}
		a.NoError(s.Close())
		reopened, err := V3TestReopen(path, pass)
		a.NoError(err)
		now := serviceReadV3(t, reopened.Brokers.store, goal.Installation, goal.Address.Key())
		a.Equal(after, now.Associated())
		if after {
			a.Equal(id, now.Identity())
		} else {
			a.Zero(now.Number())
		}
		a.NoError(reopened.Close())
	}
}

func TestV3BrokerSameIdentityAfterReopen(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	old, err := v3TestOwner(s, nil)
	a.NoError(err)
	id := old.Key.Identity()
	before, err := old.Pins.Snapshot(t.Context())
	a.NoError(err)
	a.NoError(old.Ledger.Claim(old.Key, before.Scope))
	l := activeBrokerTestV3(t, old.Brokers, 1, 1)
	expiry := uint64(time.Now().Unix() + 600)
	order, err := old.Brokers.IssueFor(l.owner, l.channel, l.service, expiry)
	a.NoError(err)
	defer order.Close()
	a.NoError(old.Close())
	fresh, err := V3TestReopen(path, pass)
	a.NoError(err)
	defer fresh.Close()
	a.Equal(id, fresh.Key.Identity())
	a.NoError(fresh.CheckBrokerOwner())
	a.Error(old.CheckBrokerOwner())
	invalid := fresh
	invalid.Key = old.Key
	a.Error(invalid.CheckBrokerOwner())
	invalid = fresh
	invalid.Pins = old.Pins
	a.Error(invalid.CheckBrokerOwner())
	after, err := fresh.Pins.Snapshot(t.Context())
	a.NoError(err)
	a.NoError(fresh.Ledger.Claim(fresh.Key, after.Scope))
	inspect := func(*peerstate.Ledger) error { return nil }
	a.ErrorIs(fresh.Ledger.InspectContact(before, inspect), peerpin.ErrChanged)
	a.NoError(fresh.Ledger.InspectContact(after, inspect))
	_, err = fresh.Brokers.IssueFor(l.owner, l.channel, l.service, expiry)
	a.ErrorIs(err, ErrV3Grant)
	next := activeBrokerTestV3(t, fresh.Brokers, 1, 2)
	_, err = next.owner.Use(next.channel, next.service, order)
	a.ErrorIs(err, ErrV3Grant)
	a.NoError(next.check())
}
