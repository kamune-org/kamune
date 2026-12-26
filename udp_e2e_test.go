package kamune

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/storage"
)

// udpAttackBurst is how many datagrams the end-to-end attacker writes
// before it forwards only captured DATA. A few hundred keeps the test light.
const udpAttackBurst = 240

// udpAttackPace is the gap between those datagrams.
const udpAttackPace = 2 * time.Millisecond

// validHello is a 1200-byte HELLO for cid with no knock. Bytes after the
// header are zero, which is the padding parseHello requires.
func validHello(cid uint32) []byte {
	b := make([]byte, udppath.HelloSize)
	b[0] = udpTypeHello
	b[1] = udppath.Version
	binary.BigEndian.PutUint32(b[4:], cid)
	return b
}

// udpJunk is a short datagram in the path layer's type range. Its length
// matches no packet, so the server counts it as malformed.
func udpJunk() []byte {
	b := make([]byte, 32)
	b[0] = 0x09
	for i := 1; i < len(b); i++ {
		b[i] = 0xff
	}
	return b
}

// udpOversize is a DATA-typed datagram larger than the path layer accepts.
// 9,000 bytes is under the 9,216-byte UDP cap macOS uses by default.
func udpOversize() []byte {
	b := make([]byte, 9000)
	b[0] = udpTypeData
	return b
}

// unmapAddr drops an IPv4-in-IPv6 mapping. The path layer stores peers that way.
func unmapAddr(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// addrIn reports whether ap is in set, ignoring IPv4-in-IPv6 mapping.
func addrIn(ap netip.AddrPort, set []netip.AddrPort) bool {
	ap = unmapAddr(ap)
	for _, s := range set {
		if unmapAddr(s) == ap {
			return true
		}
	}
	return false
}

// loopbackUDP listens on 127.0.0.1 and an ephemeral port. The caller closes it.
func loopbackUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
	return c
}

// udpRelay is the forwarder between dialers and the server. Dialers dial
// listen. Each dialer source gets one socket toward the server, and that
// socket is the path address the server sees. DATA sent toward the server
// is written a second time, and one copy is offered on captured.
type udpRelay struct {
	listen   *net.UDPConn
	server   *net.UDPAddr
	captured chan []byte

	mu      sync.Mutex
	byPeer  map[netip.AddrPort]*net.UDPConn
	conns   []*net.UDPConn
	remotes []netip.AddrPort
	err     error
	stopped bool
	once    sync.Once
	wg      sync.WaitGroup
}

// newUDPRelay listens on 127.0.0.1 and relays to server.
// captured receives DATA copies when the send does not block.
func newUDPRelay(
	t *testing.T, server *net.UDPAddr, captured chan []byte,
) *udpRelay {
	t.Helper()
	ln := loopbackUDP(t)
	f := &udpRelay{
		listen:   ln,
		server:   server,
		captured: captured,
		byPeer:   make(map[netip.AddrPort]*net.UDPConn),
	}
	f.wg.Add(1)
	go f.readDialers()
	return f
}

// addr is the address dialers dial.
func (f *udpRelay) addr() string { return f.listen.LocalAddr().String() }

// pathRemotes returns the addresses of the sockets that face the server.
func (f *udpRelay) pathRemotes() []netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]netip.AddrPort(nil), f.remotes...)
}

// dialErr returns the first error from opening a socket toward the server.
func (f *udpRelay) dialErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

// stop closes every socket and waits for the relay's goroutines.
func (f *udpRelay) stop() {
	f.once.Do(func() {
		f.mu.Lock()
		f.stopped = true
		conns := append([]*net.UDPConn(nil), f.conns...)
		f.mu.Unlock()
		_ = f.listen.Close()
		for _, c := range conns {
			_ = c.Close()
		}
		f.wg.Wait()
	})
}

func (f *udpRelay) readDialers() {
	defer f.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, from, err := f.listen.ReadFromUDP(buf)
		if err != nil || from == nil {
			return
		}
		pkt := bytes.Clone(buf[:n])
		tw := f.toward(from)
		if tw == nil {
			return
		}
		_, _ = tw.WriteTo(pkt, f.server)
		if len(pkt) > 0 && pkt[0] == udpTypeData {
			_, _ = tw.WriteTo(pkt, f.server)
			select {
			case f.captured <- pkt:
			default:
			}
		}
	}
}

// toward returns the server-facing socket for the dialer at from,
// opening one when this is the dialer's first datagram.
func (f *udpRelay) toward(from *net.UDPAddr) *net.UDPConn {
	key := unmapAddr(from.AddrPort())
	reply := net.UDPAddrFromAddrPort(key)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopped {
		return nil
	}
	if c, ok := f.byPeer[key]; ok {
		return c
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		if f.err == nil {
			f.err = err
		}
		return nil
	}
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
	f.byPeer[key] = c
	f.conns = append(f.conns, c)
	f.remotes = append(f.remotes, unmapAddr(
		c.LocalAddr().(*net.UDPAddr).AddrPort(),
	))
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		f.copyToDialer(c, reply)
	}()
	return c
}

// copyToDialer writes what the server sends back to one dialer,
// from the listen socket, so the dialer sees the address it dialed.
func (f *udpRelay) copyToDialer(conn *net.UDPConn, dialer *net.UDPAddr) {
	buf := make([]byte, 65536)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = f.listen.WriteTo(buf[:n], dialer)
	}
}

// udpAttack sends HELLOs, junk, raw KCP, oversize datagrams and captured
// DATA to dst, and records the size of every reply.
type udpAttack struct {
	conn *net.UDPConn
	dst  *net.UDPAddr
	caps <-chan []byte
	done chan struct{}

	mu       sync.Mutex
	sizes    []int
	sent     int
	recv     int
	writeErr error
	stopping atomic.Bool
	once     sync.Once
	wg       sync.WaitGroup
}

// newUDPAttack listens on 127.0.0.1 and starts sending to dst.
func newUDPAttack(
	t *testing.T, dst *net.UDPAddr, caps <-chan []byte,
) *udpAttack {
	t.Helper()
	a := &udpAttack{
		conn: loopbackUDP(t),
		dst:  dst,
		caps: caps,
		done: make(chan struct{}),
	}
	a.wg.Add(2)
	go a.send()
	go a.read()
	return a
}

// stop tells the sender to exit, drains replies for a short bound,
// and waits for both goroutines.
func (a *udpAttack) stop() {
	a.once.Do(func() {
		a.stopping.Store(true)
		close(a.done)
		_ = a.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		a.wg.Wait()
		_ = a.conn.Close()
	})
}

// local is the attacker's own address.
func (a *udpAttack) local() netip.AddrPort {
	return unmapAddr(a.conn.LocalAddr().(*net.UDPAddr).AddrPort())
}

// account returns replies, their sizes, bytes received and bytes sent.
func (a *udpAttack) account() (sizes []int, recvN, sentN int, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]int(nil), a.sizes...), a.recv, a.sent, a.writeErr
}

func (a *udpAttack) send() {
	defer a.wg.Done()
	junk := udpJunk()
	over := udpOversize()
	kcp := kcpSegment(foreignConv, kcpPushCmd, []byte{0x01})
	var id uint32 = 1
	for sentN := 0; sentN < udpAttackBurst; sentN++ {
		if !a.alive() {
			return
		}
		var pkt []byte
		select {
		case pkt = <-a.caps:
		default:
			switch sentN % 4 {
			case 0:
				pkt = validHello(id)
				id++
			case 1:
				pkt = junk
			case 2:
				pkt = kcp
			default:
				pkt = over
			}
		}
		if !a.write(pkt) || !a.pause(udpAttackPace) {
			return
		}
	}
	for {
		select {
		case <-a.done:
			return
		case pkt := <-a.caps:
			if !a.write(pkt) {
				return
			}
		}
	}
}

func (a *udpAttack) alive() bool {
	select {
	case <-a.done:
		return false
	default:
		return true
	}
}

func (a *udpAttack) pause(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-a.done:
		return false
	case <-timer.C:
		return true
	}
}

func (a *udpAttack) write(pkt []byte) bool {
	n, err := a.conn.WriteTo(pkt, a.dst)
	if err != nil {
		if !a.stopping.Load() {
			a.mu.Lock()
			if a.writeErr == nil {
				a.writeErr = err
			}
			a.mu.Unlock()
		}
		return false
	}
	a.mu.Lock()
	a.sent += n
	a.mu.Unlock()
	return true
}

func (a *udpAttack) read() {
	defer a.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, _, err := a.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		a.mu.Lock()
		a.sizes = append(a.sizes, n)
		a.recv += n
		a.mu.Unlock()
	}
}

// verifyLog records every verifier call and stores the peer, which a later
// resume needs FindPeer to see.
type verifyLog struct {
	mu    sync.Mutex
	calls []VerifyRequest
}

func (l *verifyLog) verify(
	_ context.Context, st *storage.Storage, req VerifyRequest,
) error {
	if err := st.StorePeer(req.Peer); err != nil {
		return err
	}
	l.mu.Lock()
	l.calls = append(l.calls, req)
	l.mu.Unlock()
	return nil
}

// sawResponder reports whether the server verifier ran with Resumed equal
// to resumed. The dialer's own verifier call leaves Resumed false.
func (l *verifyLog) sawResponder(resumed bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.calls {
		if c.Role == RoleResponder && c.Resumed == resumed {
			return true
		}
	}
	return false
}

// TestUDPEndToEnd is RFC008 §14.4. A dialer reaches a real loopback server
// through a forwarder that duplicates DATA, while an attacker writes at the
// server's socket.
func TestUDPEndToEnd(t *testing.T) {
	a := require.New(t)
	serverStore, cleanupServer := newTestStore(t)
	t.Cleanup(cleanupServer)
	clientStore, cleanupClient := newTestStore(t)
	t.Cleanup(cleanupClient)

	hold := make(chan struct{})
	var holdOnce sync.Once
	releaseHold := func() { holdOnce.Do(func() { close(hold) }) }
	sessions := make(chan *Transport, 4)
	var (
		live    []*Transport
		handled []*Transport
	)
	log := &verifyLog{}
	server, err := NewServer(
		"127.0.0.1:0",
		func(tr *Transport) error {
			sessions <- tr
			<-hold
			return nil
		},
		serverStore,
		log.verify,
		ServeWithUDP(),
	)
	a.NoError(err)
	go func() { _ = server.ListenAndServe() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), udpTimeout)
		defer cancel()
		_ = server.Shutdown(ctx)
	})

	pl, ok := server.listener.(*pathListener)
	a.True(ok)
	ua, ok := pl.srv.Addr().(*net.UDPAddr)
	a.True(ok)
	serverAddr := net.UDPAddrFromAddrPort(unmapAddr(ua.AddrPort()))
	before := pl.srv.Stats()

	captured := make(chan []byte, 64)
	relay := newUDPRelay(t, serverAddr, captured)
	attack := newUDPAttack(t, serverAddr, captured)
	t.Cleanup(func() {
		attack.stop()
		relay.stop()
		for _, tr := range live {
			_ = tr.CloseAbort()
		}
		releaseHold()
	})

	// 1. Cold handshake. The rate limit stays on: two handshakes from
	// 127.0.0.1 are inside the defaults.
	dialer, err := NewDialer(
		relay.addr(), clientStore, log.verify, DialWithUDP(),
	)
	a.NoError(err)
	cli, err := dialer.Dial()
	a.NoError(err, "relay: %v stats: %+v", relay.dialErr(), pl.srv.Stats())
	a.False(cli.Resumed())
	srv := recv(t, sessions)
	live = append(live, cli, srv)
	handled = append(handled, srv)
	a.True(log.sawResponder(false), "verifier did not run")

	// 2. One hundred messages each way.
	for i := range 100 {
		sendRecv(t, cli, srv, []byte{'c', byte(i)})
		sendRecv(t, srv, cli, []byte{'s', byte(i)})
	}

	// 3. Ping, then pong. The test drives the transport the handler handed
	// over, which is the server side of the session.
	a.NoError(srv.SetDeadline(time.Now().Add(udpTimeout)))
	_, err = cli.Send(Bytes([]byte("ping")), RoutePing)
	a.NoError(err)
	ping := Bytes(nil)
	md, err := srv.Receive(ping)
	a.NoError(err)
	a.Equal(RoutePing, md.Route())
	a.Equal([]byte("ping"), ping.Value)
	a.NoError(cli.SetDeadline(time.Now().Add(udpTimeout)))
	_, err = srv.Send(Bytes([]byte("pong")), RoutePong)
	a.NoError(err)
	pong := Bytes(nil)
	md, err = cli.Receive(pong)
	a.NoError(err)
	a.Equal(RoutePong, md.Route())
	a.Equal([]byte("pong"), pong.Value)

	// Transport.Close deletes the resumption row, and the server's Receive
	// of RouteCloseTransport deletes its row too, so a resume after that
	// close cannot succeed. The cold session is dropped with CloseAbort,
	// which keeps both rows. The graceful close is checked on the resumed
	// session, after the resume has been observed.
	sessionID := cli.SessionID()
	a.NoError(cli.CloseAbort())
	a.NoError(srv.CloseAbort())

	// 5. Resume over a new path through the forwarder.
	again, err := NewDialer(
		relay.addr(), clientStore, log.verify,
		DialWithUDP(), DialWithResume(sessionID),
	)
	a.NoError(err)
	cli2, err := again.Dial()
	a.NoError(err, "relay: %v stats: %+v", relay.dialErr(), pl.srv.Stats())
	a.True(cli2.Resumed())
	a.Equal(sessionID, cli2.SessionID())
	srv2 := recv(t, sessions)
	live = append(live, cli2, srv2)
	handled = append(handled, srv2)
	a.True(log.sawResponder(true), "verifier did not see the resume")
	sendRecv(t, cli2, srv2, []byte("after resume"))

	// 4. Graceful close, on the resumed session. Lossless loopback, so the
	// server's Receive is the peer's close and not a dropped connection.
	a.NoError(srv2.SetDeadline(time.Now().Add(udpTimeout)))
	closed := make(chan error, 1)
	go func() {
		_, rerr := srv2.Receive(Bytes(nil))
		closed <- rerr
	}()
	a.NoError(cli2.Close())
	a.ErrorIs(recv(t, closed), ErrPeerDisconnected)

	a.Eventually(func() bool {
		st := pl.srv.Stats()
		return st.Replay > before.Replay &&
			st.NoPath > before.NoPath &&
			st.Malformed > before.Malformed &&
			st.Foreign > before.Foreign
	}, udpTimeout, 20*time.Millisecond, "stats: %+v", pl.srv.Stats())
	attack.stop()
	sizes, recvN, sentN, werr := attack.account()
	a.NoError(werr)
	a.NotEmpty(sizes, "the attacker got no reply")
	a.LessOrEqual(recvN, sentN)
	for _, n := range sizes {
		a.LessOrEqual(n, udppath.CookieSize)
	}

	remotes := relay.pathRemotes()
	a.NotEmpty(remotes)
	a.Len(handled, 2)
	for _, tr := range handled {
		got := remoteOf(tr)
		a.True(addrIn(got, remotes),
			"remote %s, forwarder %v", got, remotes)
		a.NotEqual(attack.local(), unmapAddr(got))
	}
	select {
	case extra := <-sessions:
		t.Fatalf("handler got an extra session from %s", remoteOf(extra))
	default:
	}
}

// TestUDPExhaustionFromManySources exercises RFC008 §14.3. Both the live
// chat and the handshake awaiting verification already own ACCEPTED paths.
func TestUDPExhaustionFromManySources(t *testing.T) {
	a := require.New(t)
	n := udptest.New()
	listen := func(addr string) net.PacketConn {
		pc, err := n.Listen(addr)
		a.NoError(err)
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	pc := listen("10.255.0.1:1")
	l, err := ListenUDP(pc, UDPWithPathLimits(UDPPathLimits{MaxPaths: 2}))
	a.NoError(err)
	paths := l.(*pathListener).srv
	serverAddr := udpAddrPort(pc)

	serverStore, cleanupServer := newTestStore(t)
	t.Cleanup(cleanupServer)
	heldStore, cleanupHeld := newTestStore(t)
	t.Cleanup(cleanupHeld)
	heldPub, err := heldStore.PublicKey()
	a.NoError(err)
	heldPub = bytes.Clone(heldPub)

	hold := make(chan struct{})
	sessions := make(chan *Transport, 3)
	entered := make(chan struct{}, 1)
	expired := make(chan error, 1)
	server, err := NewServer(
		"",
		func(tr *Transport) error {
			sessions <- tr
			<-hold
			return nil
		},
		serverStore,
		func(ctx context.Context, st *storage.Storage, req VerifyRequest) error {
			if !bytes.Equal(req.Peer.PublicKey, heldPub) {
				return st.StorePeer(req.Peer)
			}
			entered <- struct{}{}
			<-ctx.Done()
			expired <- ctx.Err()
			return ctx.Err()
		},
		ServeWithListener(l),
		ServeWithVerifyTimeout(2*time.Second),
	)
	a.NoError(err)
	go func() { _ = server.ListenAndServe() }()
	t.Cleanup(func() {
		close(hold)
		ctx, stop := context.WithTimeout(context.Background(), udpTimeout)
		defer stop()
		a.NoError(server.Shutdown(ctx))
	})

	dial := func(addr string) (*Transport, *Transport) {
		tr, err := udpDial(t, listen(addr), serverAddr.String())
		a.NoError(err)
		t.Cleanup(func() { _ = tr.CloseAbort() })
		return tr, recv(t, sessions)
	}
	chat, remote := dial("10.0.1.1:0")
	sendRecv(t, chat, remote, []byte("before"))

	held := udpDialer(t, heldStore, listen("10.0.2.1:0"), serverAddr.String())
	heldDone := make(chan error, 1)
	go func() {
		tr, err := held.DialContext(t.Context())
		if tr != nil {
			_ = tr.CloseAbort()
		}
		heldDone <- err
	}()
	recv(t, entered)

	before := paths.Stats()
	probe := listen("10.0.3.1:0")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	probeDone := make(chan error, 1)
	go func() {
		p, err := udppath.Dial(ctx, probe, serverAddr, udppath.Config{})
		if p != nil {
			_ = p.Close()
		}
		probeDone <- err
	}()
	a.Eventually(func() bool {
		return paths.Stats().PathsFull > before.PathsFull
	}, time.Second, time.Millisecond)
	cancel()
	a.ErrorIs(recv(t, probeDone), context.Canceled)
	a.NoError(probe.Close())

	sendRecv(t, remote, chat, []byte("full"))
	a.Equal(before.Evicted, paths.Stats().Evicted)
	a.Equal(before.CloseSent, paths.Stats().CloseSent)
	select {
	case err := <-expired:
		t.Fatalf("verification ended before capacity checks: %v", err)
	default:
	}
	a.ErrorIs(recv(t, expired), context.DeadlineExceeded)
	a.Error(recv(t, heldDone))

	newChat, newRemote := dial("10.0.4.1:0")
	sendRecv(t, newChat, newRemote, []byte("reused"))
	sendRecv(t, chat, remote, []byte("still live"))
	a.Equal(before.Evicted, paths.Stats().Evicted)
}
