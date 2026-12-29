//go:build kamune_v3_integration

package client

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// Leave exactly the durable marker that survives loss of a setup
// owner. There is deliberately no application command for doing so.
func LosePairCheck(t *testing.T, p *V3Profile, contact string) {
	t.Helper()
	a := require.New(t)
	ref, err := contactRef(contact)
	a.NoError(err)
	view, pins, err := p.owner.Ledger.ForContact(ref)
	a.NoError(err)
	pin, err := pins.Snapshot(t.Context())
	a.NoError(err)
	a.NoError(view.Apply(&pin, func(l *peerstate.Ledger) error {
		r := l.Peers[pin.Identity]
		c, err := r.Arm(r.PairRevision)
		if err != nil {
			return err
		}
		return r.Lose(c)
	}))
}
