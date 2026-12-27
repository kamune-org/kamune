//go:build kamune_v3_integration && (darwin || linux || windows)

package broker

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestV3PinnedPairSealed(t *testing.T) {
	for _, what := range []string{"live", "pair only", "one sided", "uncommitted"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "client")
			pass := []byte("test")
			a.NoError(engine.V3TestCreate(path, pass))
			open := func() chatLocalV3 {
				store, err := engine.V3TestReopen(path, pass)
				a.NoError(err)
				t.Cleanup(func() { a.NoError(store.Close()) })
				return pairingOwnerV3(t, store)
			}
			disk := open()
			memory := pairingOwnerV3(t, newChatStoreV3(t))
			f := pairOwnersV3(t, what == "live", disk, memory)
			c := f.connect(t, otherAddrV3)
			local, remote := c.lo, c.hi
			if local.local.id != disk.id {
				local, remote = remote, local
			}
			c.selectPair(t, true)
			c.authorize(t)
			c.confirm(t)
			c.stopSignaling(t)
			if what == "pair only" {
				local.Interrupt()
			}
			if what != "uncommitted" {
				a.NoError(local.CommitPair(local.step))
			}
			switch what {
			case "live", "pair only":
				a.NoError(remote.CommitPair(remote.step))
				c.checkPair(t)
			case "one sided":
				_, err := remote.CancelPair(remote.step)
				a.NoError(err)
				a.True(memory.state(t).Peers[disk.id].Root == (peerstate.Root{}))
			}
			local.Interrupt()
			remote.Interrupt()
			before := disk.state(t)
			a.NoError(disk.peers.Close())
			a.NoError(disk.store.Close())
			next := open()
			a.True(next.id == disk.id && next.pin(t) == memory.id)
			a.Error(local.CommitPair(local.step))
			after := next.state(t)
			a.Len(after.Peers, 1)
			a.Len(after.Sessions, 1)
			old, now := before.Peers[memory.id], after.Peers[memory.id]
			a.True(old.Generation == now.Generation && old.Root == now.Root)
			saved := what != "uncommitted"
			a.True((now.Generation != (peerstate.Generation{})) == saved)
			a.True((now.Root != (peerstate.Root{})) == saved)
			for id, s := range after.Sessions {
				previous := before.Sessions[id]
				a.NotNil(previous)
				a.Equal(peerstate.Detached, s.State)
				a.True(s.Pool == previous.Pool && s.Generation == previous.Generation)
				eligible := saved && what != "pair only"
				a.True((s.Pool != (peerstate.Root{})) == eligible)
				a.True((s.Generation != (peerstate.Generation{})) == eligible)
			}
		})
	}
}
