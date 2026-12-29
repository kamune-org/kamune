//go:build kamune_v3_integration && (darwin || linux || windows)

package broker

import (
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

func nativePeerSockets(t testing.TB, extra ...netip.AddrPort) map[netip.AddrPort]net.PacketConn {
	return TestSockets(t, append([]netip.AddrPort{serverAddr, clientAddr, otherAddr}, extra...)...)
}

type savedNewPeer struct {
	redacted
	path   string
	before *peerstate.Ledger
}

// Return the two sealed stores in the roles for the next attempt,
// reversing the roles on the original invitation chat.
func saveNewPair(t *testing.T) (savedNewPeer, savedNewPeer) {
	t.Helper()
	a := require.New(t)
	folder := t.TempDir()
	pass := []byte("test")
	first, second := filepath.Join(folder, "left"), filepath.Join(folder, "right")
	a.NoError(engine.V3TestCreate(first, pass))
	a.NoError(engine.V3TestCreate(second, pass))
	x, y := diskPairOwner(t, first, pass), diskPairOwner(t, second, pass)
	f := pairOwners(t, true, x, y)
	chat := f.connect(t, otherAddr)
	chat.selectPair(t, true)
	chat.authorize(t)
	chat.confirm(t)
	chat.publish(t)
	chat.lo.Interrupt()
	chat.hi.Interrupt()
	chat.stopSignaling(t)
	f.l.service.shutdown()
	save := func(local chatLocal, path string, role peerstate.Role) savedNewPeer {
		before := local.state(t)
		before.Restart()
		a.Len(before.Sessions, 1)
		for _, row := range before.Sessions {
			a.Equal(role, row.LastRole)
			a.Equal(peerstate.Detached, row.State)
			a.True(row.Pool != (peerstate.Root{}))
		}
		a.NoError(local.peers.Close())
		a.NoError(local.store.Close())
		return savedNewPeer{path: path, before: before}
	}
	if x.id == f.listen.id {
		first, second = second, first
	}
	return save(f.dial, first, peerstate.Dialer), save(f.listen, second, peerstate.Listener)
}

func (saved savedNewPeer) reopen(t *testing.T) chatLocal {
	t.Helper()
	a := require.New(t)
	p := diskPairOwner(t, saved.path, []byte("test"))
	a.True(p.id == saved.before.Local)
	a.NotNil(saved.before.Peers[p.pin(t)])
	return p
}

// Open a fresh protected channel using only the saved deployment pin.
func newChannel(t *testing.T, pc net.PacketConn, local chatLocal, role engine.V3BrokerRole) *pinned {
	t.Helper()
	target := pinTarget(t, serverAddr, role)
	target.Automatic = true
	driver := pinEndpoint(t, pc, serverAddr, role)
	p := pinOpen(t, driver, pinBegin(t, local.store.Brokers, target, attest.PublicIdentity{}))
	require.New(t).NoError(p.automate())
	return p
}

func TestPinnedNewNativeReopen(t *testing.T) {
	a := require.New(t)
	first, second := saveNewPair(t)
	left, right := first.reopen(t), second.reopen(t)
	pcs := nativePeerSockets(t)
	_, err := pcs[clientAddr].WriteTo([]byte{0}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.3:4000")))
	a.ErrorIs(err, errDestination)
	service := serve(t, pcs[serverAddr])
	lp := newChannel(t, pcs[clientAddr], left, engine.V3Listen)
	dp := newChannel(t, pcs[otherAddr], right, engine.V3Dial)
	l, d := lp.pairedContact(t, left, right), dp.pairedContact(t, right, left)
	beforeL, beforeD := left.state(t), right.state(t)
	ctx := timedPairCtx(t)
	matchNew(t, ctx, l, d)
	lt, dt := l.startNew(ctx), d.startNew(ctx)
	listen, dial := newResult(t, ctx, lt), newResult(t, ctx, dt)
	a.NoError(listen.err)
	a.NoError(dial.err)
	le, de := l.attached(t, beforeL), d.attached(t, beforeD)
	a.True(le.ID == de.ID && le.Pool == de.Pool)
	a.Equal(peerstate.Listener, le.LastRole)
	a.Equal(peerstate.Dialer, de.LastRole)
	a.NoError(l.driver.paths.close(ctx))
	d.close()
	service.shutdown()
	newTraffic(t, ctx, listen.chat, dial.chat)
	listen.chat.Interrupt()
	dial.chat.Interrupt()
	for i, local := range []chatLocal{left, right} {
		saved := local.state(t)
		saved.Restart()
		a.NoError(local.peers.Close())
		a.NoError(local.store.Close())
		open := []savedNewPeer{first, second}[i].reopen(t)
		owner := open.pin(t)
		after := open.state(t)
		a.NotNil(after.Peers[owner])
		a.NotNil(saved.Peers[owner])
		a.True(open.id == local.id && *after.Peers[owner] == *saved.Peers[owner])
		a.Len(after.Sessions, 2)
		for id, row := range saved.Sessions {
			a.NotNil(after.Sessions[id])
			a.Equal(peerstate.Detached, row.State)
			a.True(row.Pool != (peerstate.Root{}) && *after.Sessions[id] == *row)
		}
	}
}
