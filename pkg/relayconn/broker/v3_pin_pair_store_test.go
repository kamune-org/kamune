//go:build kamune_v3_integration && (darwin || linux || windows)

package broker

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func diskPairOwnerV3(t *testing.T, path string, pass []byte) chatLocalV3 {
	t.Helper()
	a := require.New(t)
	store, err := engine.V3TestReopen(path, pass)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(store.Close()) })
	return pairingOwnerV3(t, store)
}

func TestV3PinnedPairSealed(t *testing.T) {
	for _, what := range []string{"live", "pair only", "one sided", "uncommitted"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "client")
			pass := []byte("test")
			a.NoError(engine.V3TestCreate(path, pass))
			disk := diskPairOwnerV3(t, path, pass)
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
			next := diskPairOwnerV3(t, path, pass)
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

func TestV3PinnedRouteReopen(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "client")
	pass := []byte("test")
	a.NoError(engine.V3TestCreate(path, pass))
	disk := diskPairOwnerV3(t, path, pass)
	other := pairingOwnerV3(t, newChatStoreV3(t))
	f := pairOwnersV3(t, true, disk, other)
	c := f.connect(t, otherAddrV3)
	c.selectPair(t, true)
	c.authorize(t)
	c.confirm(t)
	c.lo.Interrupt()
	c.hi.Interrupt()
	c.publish(t)
	c.stopSignaling(t)
	p := f.l.openRoute(t, disk, engine.V3TestListen, "192.0.2.80:7410")
	r := p.routeFor(t, disk, other)
	prior := p.deriveRoute(t, r)
	defer clear(prior.RID[:])
	order := routeOrderV3(t, r)
	p.noRouteTraffic(t)
	p.close()
	a.NoError(disk.peers.Close())
	a.NoError(disk.store.Close())
	next := diskPairOwnerV3(t, path, pass)
	a.True(next.id == disk.id && next.pin(t) == other.id)
	q := f.l.openRoute(t, next, engine.V3TestListen, "192.0.2.80:7411")
	_, err := r.Order(timedPairCtxV3(t))
	a.ErrorIs(err, engine.ErrV3Grant)
	_, err = q.prepareRoute(order)
	a.ErrorIs(err, engine.ErrV3Grant)
	current := q.deriveRoute(t, q.routeFor(t, next, other))
	defer clear(current.RID[:])
	a.True(prior.RID == current.RID && prior.Life != current.Life)
	q.noRouteTraffic(t)
	state := next.state(t)
	a.Len(state.Sessions, 1)
	for _, session := range state.Sessions {
		a.True(session.Pool == (peerstate.Root{}) && session.Generation == (peerstate.Generation{}))
	}
}
