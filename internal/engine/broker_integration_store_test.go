//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestBrokerSealedSocketLoss(t *testing.T) {
	for _, after := range []bool{false, true} {
		a := require.New(t)
		s, path, pass := testWriter(t)
		b := Brokers{store: s}
		goal, route := brokerTestPath(t)
		id := syntheticPeer(t, 16)
		lost := make(chan struct{})
		setup, err := b.Begin(t.Context(), goal, id)
		a.NoError(err)
		c, ch := brokerTestProof(t, setup, route, lost, id)
		n, _ := readTable(t, s)
		tx := pinTransaction{database: s.db}
		if after {
			tx.after = func() { close(lost) }
		} else {
			tx.before = func() { close(lost) }
		}
		s.db = tx
		g, err := c.Ready(ch)
		a.ErrorIs(err, ErrRequest)
		a.Zero(g)
		a.Empty(s.trust.pending)
		a.Empty(s.trust.live)
		current, _ := readTable(t, s)
		if after {
			a.Equal(n+1, current)
		} else {
			a.Equal(n, current)
		}
		a.NoError(s.Close())
		reopened, err := TestReopen(path, pass)
		a.NoError(err)
		now := serviceRead(t, reopened.Brokers.store, goal.Installation, goal.Address.Key())
		a.Equal(after, now.Associated())
		if after {
			a.Equal(id, now.Identity())
		} else {
			a.Zero(now.Number())
		}
		a.NoError(reopened.Close())
	}
}

func TestBrokerSameIdentityAfterReopen(t *testing.T) {
	a := require.New(t)
	s, path, pass := testWriter(t)
	old, err := newOwner(s, nil)
	a.NoError(err)
	id := old.Key.Identity()
	before, err := old.Pins.Snapshot(t.Context())
	a.NoError(err)
	a.NoError(old.Ledger.Claim(old.Key, before.Scope))
	l := activeBrokerTest(t, old.Brokers, 1, 1)
	expiry := uint64(time.Now().Unix() + 600)
	order, err := old.Brokers.IssueFor(l.owner, l.channel, l.service, expiry)
	a.NoError(err)
	defer order.Close()
	a.NoError(old.Close())
	fresh, err := TestReopen(path, pass)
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
	a.ErrorIs(err, ErrGrant)
	next := activeBrokerTest(t, fresh.Brokers, 1, 2)
	_, err = next.owner.Use(next.channel, next.service, order)
	a.ErrorIs(err, ErrGrant)
	a.NoError(next.check())
}
