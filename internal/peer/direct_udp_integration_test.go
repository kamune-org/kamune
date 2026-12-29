//go:build kamune_v3_integration && (darwin || linux || windows)

package peer

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/udppath"
)

type liveUDP struct {
	ctx            context.Context
	client, server brokerPeerFixture
	dial           *directUDP
	listener       *udpListener
	addr           netip.AddrPort
	prior          sessionID
	verified       atomic.Int32
}

func (u *liveUDP) check(local, remote brokerPeerFixture) V3TestBrokerVerifier {
	return func(ctx context.Context, c V3TestBrokerComparison) error {
		if !c.Pinned || c.Local != local.id || c.Candidate != remote.id {
			return ErrVerification
		}
		u.verified.Add(1)
		return ctx.Err()
	}
}

func udpSocket(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	require.New(t).NoError(err)
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func pairedUDP(t *testing.T, sealed bool, paths int) *liveUDP {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	t.Cleanup(cancel)
	c := storedBrokerPeer(t, v3Owners(t, sealed)(), true, nil)
	s := storedBrokerPeer(t, v3Owners(t, sealed)(), true, nil)
	u := &liveUDP{ctx: ctx, client: c, server: s}
	x, y := directChat(t, c.peers.owner, s.peers.owner, "")
	_, err := c.selectUDP(ctx, s.id, u.check(c, s))
	a.Error(err)
	pairDirect(t, x, y, establishPair)
	u.prior = x.attached.id
	x.interrupt()
	y.interrupt()
	u.dial, err = c.selectUDP(ctx, s.id, u.check(c, s))
	a.NoError(err)
	listen, err := s.selectUDP(ctx, c.id, u.check(s, c))
	a.NoError(err)
	pc := udpSocket(t)
	u.addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	pool := newAdmission(initialBudgets())
	t.Cleanup(pool.shutdown)
	u.listener, err = listen.listen(ctx, pc, u.addr.Addr(), pool, udppath.Limits{MaxPaths: paths})
	a.NoError(err)
	t.Cleanup(u.listener.close)
	return u
}

type udpResult struct {
	chat V3TestBrokerChat
	err  error
}

func udpAsync(f func() (V3TestBrokerChat, error)) <-chan udpResult {
	out := make(chan udpResult, 1)
	go func() { c, err := f(); out <- udpResult{c, err} }()
	return out
}

func udpReceive(t *testing.T, ch <-chan udpResult) udpResult {
	t.Helper()
	select {
	case r := <-ch:
		t.Cleanup(r.chat.Interrupt)
		return r
	case <-time.After(8 * time.Second):
		t.Fatal("UDP peer setup did not finish")
	}
	return udpResult{}
}

func (u *liveUDP) chat(t *testing.T, id sessionID) (V3TestBrokerChat, V3TestBrokerChat) {
	t.Helper()
	a := require.New(t)
	ch := udpAsync(u.listener.accept)
	x, err := u.dial.dial(u.ctx, u.addr, id)
	a.NoError(err)
	t.Cleanup(x.Interrupt)
	y := udpReceive(t, ch)
	a.NoError(y.err)
	a.True(x.SameSession(y.chat))
	if id != "" {
		a.Equal(id, x.id)
	}
	brokerPairMessage(t, x, y.chat)
	brokerPairMessage(t, y.chat, x)
	return x, y.chat
}

func TestPairedDirectUDP(t *testing.T) {
	for _, mode := range []string{"incognito", "sealed"} {
		t.Run(mode, func(t *testing.T) {
			a := require.New(t)
			u := pairedUDP(t, mode == "sealed", 0)
			client, server := u.client.peers.owner, u.server.peers.owner
			initial := localState(t, client).Sessions[peerstate.ID(u.prior)].Pool
			x, y := u.chat(t, u.prior)
			current := localState(t, server).Sessions[peerstate.ID(x.id)].Pool
			a.True(current != initial && current != (peerstate.Root{}))
			z, w := u.chat(t, "")
			a.NotEqual(x.id, z.id)
			x.Interrupt()
			// No authenticated close reached the old remote owner.
			busy := udpAsync(u.listener.accept)
			_, err := u.dial.dial(u.ctx, u.addr, x.id)
			a.ErrorIs(err, peerstate.ErrBusy)
			a.ErrorIs(udpReceive(t, busy).err, peerstate.ErrBusy)
			a.True(current == localState(t, server).Sessions[peerstate.ID(x.id)].Pool)
			y.Interrupt()
			fresh, other := u.chat(t, x.id)
			a.Equal(int32(8), u.verified.Load())
			a.True(current != localState(t, client).Sessions[peerstate.ID(x.id)].Pool)
			checkDrained(t, u.listener.pool)
			u.listener.close()
			brokerPairMessage(t, w, z)
			brokerPairMessage(t, fresh, other)
			closed := asyncSend(func() error { return client.disconnect(fresh.r) })
			_, err = other.Next()
			a.ErrorIs(err, ErrPeerClose)
			a.NoError(<-closed)
			for _, o := range []*localOwner{client, server} {
				a.Equal(peerstate.Closed, localState(t, o).Sessions[peerstate.ID(x.id)].State)
			}
			z.Interrupt()
			w.Interrupt()
			// Change carrier and reverse roles again.
			i, j := directChat(t, server, client, z.id)
			i.interrupt()
			j.interrupt()
		})
	}
}

func TestPairedDirectUDPAdmission(t *testing.T) {
	a := require.New(t)
	u := pairedUDP(t, false, 0)
	s := u.listener.server
	key, err := u.dial.knock(u.ctx)
	a.NoError(err)
	defer key.discard()
	wrong := key.value
	wrong[0] ^= 1
	for _, k := range [][]byte{nil, wrong[:]} {
		before := s.Stats()
		pc := udpSocket(t)
		ctx, cancel := context.WithTimeout(u.ctx, 2*time.Second)
		ch := asyncSend(func() error {
			p, err := udppath.Dial(ctx, pc, u.addr, udppath.Config{KnockKey: k})
			if p != nil {
				_ = p.Close()
			}
			return err
		})
		a.Eventually(func() bool { return s.Stats().KnockFail > before.KnockFail }, time.Second, time.Millisecond)
		cancel()
		a.Error(<-ch)
		a.Equal(before.CookieSent, s.Stats().CookieSent)
	}
	// A correct path knock cannot substitute for the pinned peer.
	p, err := udppath.Dial(u.ctx, udpSocket(t), u.addr, udppath.Config{KnockKey: key.value[:]})
	a.NoError(err)
	w, err := openPathKCP(p)
	a.NoError(err)
	defer w.Close()
	extra := openBrokerFixture(t)
	pending, hello, err := v3Policy(extra.store, u.server.id).start(u.ctx)
	a.NoError(err)
	defer pending.discard()
	in := udpAsync(u.listener.accept)
	v, err := framedResponder(pending, w, hello, time.Now(), time.Now().Add(4*time.Second))
	a.NoError(err)
	defer v.h.discard()
	auth, err := v.initiate(request{mode: wantNew})
	a.NoError(err)
	a.NoError(writeFrame(w, auth))
	a.ErrorIs(udpReceive(t, in).err, ErrPeerKeyMismatch)
	a.Zero(u.verified.Load())
	a.Equal(u.client.id, u.server.pin(t).Identity)
	a.Len(localState(t, u.server.peers.owner).Sessions, 1)
	u.chat(t, "")
}

func TestPairedDirectUDPStaleHandoff(t *testing.T) {
	a := require.New(t)
	u := pairedUDP(t, false, 0)
	l := u.listener
	out := udpAsync(func() (V3TestBrokerChat, error) { return u.dial.dial(u.ctx, u.addr, "") })
	p, err := l.server.Accept()
	a.NoError(err)
	at := time.Now()
	a.True(l.revision.Permits(p))
	paused, err := l.revision.PauseForCommit()
	a.NoError(err)
	current, err := paused.Abort()
	a.NoError(err)
	a.False(current.Permits(p))
	_, err = l.acceptPath(p, at)
	a.ErrorIs(err, ErrRouting)
	a.Error(udpReceive(t, out).err)
	a.Zero(u.verified.Load())
	checkDrained(t, l.pool)
}

func TestPairedDirectUDPRevokeUnderLoad(t *testing.T) {
	a := require.New(t)
	u := pairedUDP(t, false, 2)
	l := u.listener
	x, y := u.chat(t, "")
	blocked := make(chan struct{})
	l.verify = func(ctx context.Context, _ V3TestBrokerComparison) error {
		close(blocked)
		<-ctx.Done()
		return ctx.Err()
	}
	in := udpAsync(l.accept)
	out := udpAsync(func() (V3TestBrokerChat, error) { return u.dial.dial(u.ctx, u.addr, u.prior) })
	select {
	case <-blocked:
	case <-time.After(4 * time.Second):
		t.Fatal("listener verifier did not start")
	}
	ctx, cancel := context.WithTimeout(u.ctx, 2*time.Second)
	defer cancel()
	third := udpAsync(func() (V3TestBrokerChat, error) { return u.dial.dial(ctx, u.addr, "") })
	a.Eventually(func() bool { return l.server.Stats().PathsFull != 0 }, time.Second, time.Millisecond)
	cancel()
	a.Error(udpReceive(t, third).err)
	a.Zero(l.server.Stats().Evicted)
	brokerPairMessage(t, x, y)
	select {
	case <-in:
		t.Fatal("accepted verifier was displaced")
	default:
	}
	a.NoError(u.server.peers.owner.revoke(l.pin, l.before))
	a.Error(udpReceive(t, in).err)
	a.Error(udpReceive(t, out).err)
	select {
	case <-l.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("listener survived revocation")
	}
	_, err := l.knock(u.ctx)
	a.ErrorIs(err, ErrPairStale)
	_, err = l.accept()
	a.ErrorIs(err, udppath.ErrListenerClosed)
	a.Error(y.Send([]byte("closed")))
	checkDrained(t, l.pool)
}

func TestDirectUDPUnclaimedSocket(t *testing.T) {
	a := require.New(t)
	u := pairedUDP(t, false, 1)
	app := &V3TestApplication{relay: &relayPeers{V3TestBrokerPeers: u.dial.peers}, tcp: u.listener.pool}
	local := netip.MustParseAddrPort("127.0.0.1:0")
	wait, err := app.PrepareUDP(u.ctx, local, u.addr, true, nil)
	a.NoError(err)
	address := wait.Address()
	a.NoError(u.client.peers.owner.shutdown())
	a.Empty(u.client.peers.pending)
	free, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp4", address)
	a.NoError(err)
	a.NoError(free.Close())
	_, err = wait.Open(u.ctx)
	a.ErrorIs(err, ErrRouting)
}
