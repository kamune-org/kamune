//go:build kamune_v3_integration && (darwin || linux || windows)

package peer

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestBrokerPeerPairWriteFailure(t *testing.T) {
	for _, what := range []string{"failed stage", "lost acknowledgement"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			open := v3Owners(t, true)
			store := open()
			first, err := V3TestOpenPairingBrokerPeers(t.Context(), store)
			a.NoError(err)
			t.Cleanup(func() { _ = first.Close() })
			left := brokerPeerFixture{first, store, store.Key.Identity()}
			right := brokerPeerWithPairing(t, true)
			x := brokerStreamBetween(t, "pair", left, right)
			dial, listen := x.exchange(t, "pair")
			defer dial.chat.Interrupt()
			defer listen.chat.Interrupt()
			a.NoError(dial.err)
			a.NoError(listen.err)
			local, remote := mutualBrokerPair(t, dial.chat, listen.chat)
			failure := errors.New("pair transaction interrupted")
			saved := what == "lost acknowledgement"
			j := &brokerPairJournal{before: failure}
			if saved {
				j.before = nil
				j.ack = func() error { return failure }
			}
			left.journal(j)
			err = dial.chat.CommitPair(local)
			a.ErrorIs(err, failure)
			a.ErrorIs(err, ErrOwnerUnavailable)
			a.ErrorIs(dial.chat.CommitPair(local), ErrOwnerUnavailable)
			_, err = left.begin(brokerPeerCtx(t), dialer, right.id, refuseBrokerPeer)
			a.ErrorIs(err, ErrOwnerUnavailable)
			a.NoError(listen.chat.CommitPair(remote))
			confirmed := localState(t, right.peers.owner).Peers[left.id]
			a.True(confirmed.Root != (peerstate.Root{}))
			a.ErrorIs(first.Close(), failure)
			a.NoError(store.Close())
			again := open()
			peers, err := V3TestOpenPairingBrokerPeers(t.Context(), again)
			a.NoError(err)
			defer func() { a.NoError(peers.Close()) }()
			state := localState(t, peers.peers.owner)
			peer := state.Peers[right.id]
			a.NotNil(peer)
			a.True(v3Current(t, again).Identity == right.id)
			a.True((peer.Root != (peerstate.Root{})) == saved)
			a.True((peer.Generation != (peerstate.Generation{})) == saved)
			if saved {
				a.True(peer.Root == confirmed.Root && peer.Generation == confirmed.Generation)
			}
			a.Len(state.Sessions, 1)
			for _, s := range state.Sessions {
				a.True(s.Generation == peer.Generation)
				a.True((s.Pool != (peerstate.Root{})) == saved)
			}
			a.Error(dial.chat.CommitPair(local))
		})
	}
}
