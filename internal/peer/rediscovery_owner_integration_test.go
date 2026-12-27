//go:build kamune_v3_integration && (darwin || linux || windows)

package peer

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestV3RediscoveryAfterReopen(t *testing.T) {
	a := require.New(t)
	reopen := v3Owners(t, true)
	store := reopen()
	dial := openTestOwner(t, store)
	listen := openTestOwner(t, v3Owners(t, false)())
	x, y := directChat(t, dial, listen, "")
	id := x.attached.id
	pairDirect(t, x, y, establishPair)
	x.interrupt()
	y.interrupt()
	s := chooseRetry(t, dial, viaRelay)
	q, d, err := dial.rediscover(t.Context(), x, id, searchTransport, s, false)
	a.NoError(err)
	for range 3 {
		_, none, err := q.claim(d.ticket, s)
		a.NoError(err)
		a.Zero(none)
		d, err = q.report(d.ticket, searchMissing)
		a.NoError(err)
	}
	a.Equal(retryEnterStable, d.action)
	a.NoError(dial.shutdown())
	a.NoError(store.Close())
	at, stopped, err := q.claim(d.ticket, s)
	a.True(at.IsZero())
	a.ErrorIs(err, ErrShutdown)
	a.Equal(retryStop, stopped.action)

	for range 2 {
		store = reopen()
		dial = openTestOwner(t, store)
		entry := localState(t, dial).Sessions[peerstate.ID(id)]
		a.Equal(peerstate.Detached, entry.State)
		a.True(entry.Pool != (peerstate.Root{}))
		a.Empty(dial.drops)
		// Even a new selection and an eligible session cannot
		// prove whether stable discovery already started.
		s = chooseRetry(t, dial, viaRelay)
		_, stopped, err = dial.rediscover(t.Context(), x, id, searchTransport, s, false)
		a.ErrorIs(err, peerstate.ErrOwner)
		a.Equal(retryStop, stopped.action)
		a.NoError(dial.shutdown())
		a.NoError(store.Close())
	}
}
