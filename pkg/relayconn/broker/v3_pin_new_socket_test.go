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

// Confine this network to pre-bound udp4 loopback sockets.
// Simulate fixed external endpoints with documentation addresses.
// Every datagram still traverses the kernel. The normal policy, including
// rejection of an actual loopback Match, remains in force above this.
type nativePeerSocketV3 struct {
	net.PacketConn
	local   netip.AddrPort
	in, out map[netip.AddrPort]netip.AddrPort
}

func nativePeerSocketsV3(t testing.TB, extra ...netip.AddrPort) map[netip.AddrPort]net.PacketConn {
	t.Helper()
	in, out := make(map[netip.AddrPort]netip.AddrPort), make(map[netip.AddrPort]netip.AddrPort)
	pcs := make(map[netip.AddrPort]net.PacketConn)
	for _, addr := range append([]netip.AddrPort{serverAddrV3, clientAddrV3, otherAddrV3}, extra...) {
		pc := loopbackV3(t)
		physical := addressOfV3(t, pc)
		in[physical], out[addr] = addr, physical
		pcs[addr] = &nativePeerSocketV3{PacketConn: pc, local: addr, in: in, out: out}
	}
	return pcs
}

func (s *nativePeerSocketV3) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(s.local)
}

func (s *nativePeerSocketV3) WriteTo(raw []byte, to net.Addr) (int, error) {
	addr, ok := udpAddressV3(to)
	dst, known := s.out[addr]
	if !ok || !known || !dst.Addr().IsLoopback() {
		return 0, errV3Destination
	}
	return s.PacketConn.WriteTo(raw, net.UDPAddrFromAddrPort(dst))
}

func (s *nativePeerSocketV3) ReadFrom(raw []byte) (int, net.Addr, error) {
	for {
		n, from, err := s.PacketConn.ReadFrom(raw)
		if err != nil {
			return n, nil, err
		}
		src, ok := udpAddressV3(from)
		if addr, known := s.in[src]; ok && known {
			return n, net.UDPAddrFromAddrPort(addr), nil
		}
	}
}

type savedNewPeerV3 struct {
	v3Redacted
	path   string
	before *peerstate.Ledger
}

// Return the two sealed stores in the roles for the next attempt,
// reversing the roles on the original invitation chat.
func saveNewPairV3(t *testing.T) (savedNewPeerV3, savedNewPeerV3) {
	t.Helper()
	a := require.New(t)
	folder := t.TempDir()
	pass := []byte("test")
	first, second := filepath.Join(folder, "left"), filepath.Join(folder, "right")
	a.NoError(engine.V3TestCreate(first, pass))
	a.NoError(engine.V3TestCreate(second, pass))
	x, y := diskPairOwnerV3(t, first, pass), diskPairOwnerV3(t, second, pass)
	f := pairOwnersV3(t, true, x, y)
	chat := f.connect(t, otherAddrV3)
	chat.selectPair(t, true)
	chat.authorize(t)
	chat.confirm(t)
	chat.publish(t)
	chat.lo.Interrupt()
	chat.hi.Interrupt()
	chat.stopSignaling(t)
	f.l.service.shutdown()
	save := func(local chatLocalV3, path string, role peerstate.Role) savedNewPeerV3 {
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
		return savedNewPeerV3{path: path, before: before}
	}
	if x.id == f.listen.id {
		first, second = second, first
	}
	return save(f.dial, first, peerstate.Dialer), save(f.listen, second, peerstate.Listener)
}

func (saved savedNewPeerV3) reopen(t *testing.T) chatLocalV3 {
	t.Helper()
	a := require.New(t)
	p := diskPairOwnerV3(t, saved.path, []byte("test"))
	a.True(p.id == saved.before.Local)
	a.NotNil(saved.before.Peers[p.pin(t)])
	return p
}

// Open a fresh protected channel using only the saved deployment pin.
func newChannelV3(t *testing.T, pc net.PacketConn, local chatLocalV3, role engine.V3TestBrokerRole) *pinnedV3 {
	t.Helper()
	target := pinTargetV3(t, serverAddrV3, role)
	target.Automatic = true
	driver := pinEndpointV3(t, pc, serverAddrV3, role)
	p := pinOpenV3(t, driver, pinBeginV3(t, local.store.Brokers, target, attest.PublicIdentity{}))
	require.New(t).NoError(p.automate())
	return p
}

func TestV3PinnedNewNativeReopen(t *testing.T) {
	a := require.New(t)
	first, second := saveNewPairV3(t)
	left, right := first.reopen(t), second.reopen(t)
	pcs := nativePeerSocketsV3(t)
	_, err := pcs[clientAddrV3].WriteTo([]byte{0}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.3:4000")))
	a.ErrorIs(err, errV3Destination)
	service := serveV3(t, pcs[serverAddrV3])
	lp := newChannelV3(t, pcs[clientAddrV3], left, engine.V3TestListen)
	dp := newChannelV3(t, pcs[otherAddrV3], right, engine.V3TestDial)
	l, d := lp.pairedContact(t, left, right), dp.pairedContact(t, right, left)
	beforeL, beforeD := left.state(t), right.state(t)
	ctx := timedPairCtxV3(t)
	matchNewV3(t, ctx, l, d)
	lt, dt := l.startNew(ctx), d.startNew(ctx)
	listen, dial := newResultV3(t, ctx, lt), newResultV3(t, ctx, dt)
	a.NoError(listen.err)
	a.NoError(dial.err)
	le, de := l.attached(t, beforeL), d.attached(t, beforeD)
	a.True(le.ID == de.ID && le.Pool == de.Pool)
	a.Equal(peerstate.Listener, le.LastRole)
	a.Equal(peerstate.Dialer, de.LastRole)
	a.NoError(l.driver.paths.close(ctx))
	d.close()
	service.shutdown()
	newTrafficV3(t, ctx, listen.chat, dial.chat)
	listen.chat.Interrupt()
	dial.chat.Interrupt()
	for i, local := range []chatLocalV3{left, right} {
		saved := local.state(t)
		saved.Restart()
		a.NoError(local.peers.Close())
		a.NoError(local.store.Close())
		open := []savedNewPeerV3{first, second}[i].reopen(t)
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
