//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"testing"

	"github.com/stretchr/testify/require"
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
