package udppath

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

const directIP = "198.51.100.21"

func firstListener(t *testing.T, n *udptest.Net, cfg Config) (*Server, Direct) {
	t.Helper()
	a := require.New(t)
	pc, err := n.Listen("203.0.113.10:0")
	a.NoError(err)
	s, d, err := NewFirstContact(pc, cfg, netip.MustParseAddr("::ffff:"+directIP))
	a.NoError(err)
	t.Cleanup(func() { _ = s.Close() })
	return s, d
}

// A COOKIE for the barrier CID must be the very next reply. This detects
// replies to earlier invalid packets without a timing assumption.
func cookieBarrier(t *testing.T, c *rawClient, cid uint32) [cookieLen]byte {
	t.Helper()
	a := require.New(t)
	c.send(encodeHello(cid, c.knock))
	pkt, ok := c.next(time.Second)
	a.True(ok)
	m, err := parseCookie(pkt)
	a.NoError(err)
	a.Equal(cid, m.cid)
	return m.cookie
}

func TestDirectRejectsInvalidPolicy(t *testing.T) {
	a := require.New(t)
	n := udptest.New()
	pc, err := n.Listen("203.0.113.10:0")
	a.NoError(err)
	t.Cleanup(func() { _ = pc.Close() })
	ip := netip.MustParseAddr(directIP)
	gen := [32]byte{1}
	key := bytes.Repeat([]byte{2}, 32)
	for _, peer := range []netip.Addr{
		{}, netip.IPv4Unspecified(), netip.IPv6Unspecified(),
		netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("255.255.255.255"),
	} {
		_, _, err = NewFirstContact(pc, Config{}, peer)
		a.ErrorIs(err, ErrPolicy)
	}
	conflict := Config{KnockKey: key}
	_, _, err = NewFirstContact(pc, conflict, ip)
	a.ErrorIs(err, ErrPolicy)
	_, _, err = NewPaired(pc, conflict, ip, gen, key)
	a.ErrorIs(err, ErrPolicy)
	_, _, err = NewPaired(pc, Config{Limits: Limits{MaxPaths: -1}}, ip, gen, key)
	a.Error(err)
	for _, tc := range []struct {
		generation [32]byte
		key        []byte
	}{
		{[32]byte{}, key}, {gen, nil}, {gen, []byte{}},
		{gen, key[:31]}, {gen, make([]byte, 32)}, {gen, make([]byte, 33)},
	} {
		s, d, err := NewPaired(pc, Config{}, ip, tc.generation, tc.key)
		a.ErrorIs(err, ErrPolicy)
		a.Nil(s)
		a.Zero(d)
		s, d = firstListener(t, n, Config{})
		paused, err := d.PauseForCommit()
		a.NoError(err)
		_, err = paused.Install(tc.generation, tc.key)
		a.ErrorIs(err, ErrPolicy)
		_, err = paused.Abort()
		a.ErrorIs(err, ErrRevision)
		s.enqueue(netip.AddrPortFrom(ip, 1), encodeHello(1, nil))
		a.Empty(s.hsQueue)
		a.Equal(installing, s.policy.phase)
		_, err = paused.Install(gen, key)
		a.NoError(err)
	}
	// The rejected constructors never took the socket or aliased the key.
	s, d, err := NewPaired(pc, Config{}, ip, gen, key)
	a.NoError(err)
	t.Cleanup(func() { _ = s.Close() })
	c := newRawClient(t, n, directIP, listenAddr(s))
	c.knock = bytes.Clone(key)
	clear(key)
	cookieBarrier(t, c, 1)
	a.NoError(s.Close())
	_, err = d.Suspend()
	a.ErrorIs(err, ErrRevision)
}

func TestDirectRevisionsAndClearance(t *testing.T) {
	a := require.New(t)
	n := udptest.New()
	s, first := firstListener(t, n, Config{})
	other, unrelated := firstListener(t, n, Config{})
	key1, key2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	gen1, gen2 := [32]byte{1}, [32]byte{2}
	var zero Direct
	_, err := zero.PauseForCommit()
	a.ErrorIs(err, ErrRevision)
	_, err = zero.Abort()
	a.ErrorIs(err, ErrRevision)
	_, err = zero.Install(gen1, key1)
	a.ErrorIs(err, ErrRevision)
	_, err = zero.Resume(gen1, key1)
	a.ErrorIs(err, ErrRevision)
	a.False(zero.Permits(nil))
	_, err = first.Suspend()
	a.ErrorIs(err, ErrRevision)
	_, err = first.Install(gen1, key1)
	a.ErrorIs(err, ErrRevision)

	pending, err := first.PauseForCommit()
	a.NoError(err)
	_, err = (Direct{s, unrelated.stamp}).Install(gen1, key1)
	a.ErrorIs(err, ErrRevision)
	_, err = (Direct{other, pending.stamp}).Abort()
	a.ErrorIs(err, ErrRevision)
	restored, err := pending.Abort()
	a.NoError(err)
	a.NotSame(first.stamp, restored.stamp)
	_, err = first.PauseForCommit()
	a.ErrorIs(err, ErrRevision)
	_, err = pending.Install(gen1, key1)
	a.ErrorIs(err, ErrRevision)
	c := newRawClient(t, n, directIP, listenAddr(s))
	cookieBarrier(t, c, 1)

	pending, err = restored.PauseForCommit()
	a.NoError(err)
	paired, err := pending.Install(gen1, key1)
	a.NoError(err)
	_, err = pending.Abort()
	a.ErrorIs(err, ErrRevision)
	suspended, err := paired.Suspend()
	a.NoError(err)
	_, err = suspended.Abort()
	a.ErrorIs(err, ErrRevision)
	_, err = suspended.Resume(gen2, key1)
	a.ErrorIs(err, ErrPolicy)
	_, err = suspended.Resume(gen1, key2)
	a.ErrorIs(err, ErrPolicy)
	resumed, err := suspended.Resume(gen1, key1)
	a.NoError(err)
	_, err = suspended.Resume(gen1, key1)
	a.ErrorIs(err, ErrRevision)

	pending, err = resumed.PauseForCommit()
	a.NoError(err)
	resumed, err = pending.Abort()
	a.NoError(err)
	c.knock = key1
	cookieBarrier(t, c, 2)
	suspended, err = resumed.Suspend()
	a.NoError(err)
	_, err = suspended.Install(gen1, key2)
	a.ErrorIs(err, ErrPolicy)
	_, err = suspended.Install(gen2, key1)
	a.ErrorIs(err, ErrPolicy)
	_, err = suspended.Resume(gen1, key1)
	a.ErrorIs(err, ErrRevision)
	_, err = suspended.Abort()
	a.ErrorIs(err, ErrRevision)
	owned := bytes.Clone(key2)
	current, err := suspended.Install(gen2, owned)
	a.NoError(err)
	clear(owned)
	_, err = suspended.Install(gen1, key1)
	a.ErrorIs(err, ErrRevision)
	c.send(encodeHello(3, key1))
	c.knock = key2
	cookieBarrier(t, c, 4)
	a.Equal(uint64(1), s.Stats().KnockFail)
	a.NoError(s.Close())
	_, err = current.PauseForCommit()
	a.ErrorIs(err, ErrRevision)
	a.Nil(s.knock)
}

func TestDirectRechecksWorkerRevision(t *testing.T) {
	for _, typ := range []byte{typeHello, typeInit} {
		t.Run(map[byte]string{typeHello: "COOKIE", typeInit: "ACCEPT"}[typ], func(t *testing.T) {
			a := require.New(t)
			n := udptest.New()
			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			var block atomic.Bool
			s, d := firstListener(t, n, Config{Clock: testClock(), Allow: func(netip.AddrPort) bool {
				if block.Swap(false) {
					close(entered)
					<-release
				}
				return true
			}})
			defer unblock()
			c := newRawClient(t, n, directIP, listenAddr(s))
			pkt := encodeHello(1, nil)
			if typ == typeInit {
				cookie := cookieBarrier(t, c, 1)
				pkt = encodeInit(1, cookie, newPrivate(t).PublicKey().Bytes(), nil)
			}
			block.Store(true)
			c.send(pkt)
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("source filter was not called")
			}
			// Even a queued packet with the next key belongs to the old revision.
			c.knock = bytes.Repeat([]byte{3}, 32)
			c.send(encodeHello(2, c.knock))
			eventually(t, func() bool { return len(s.hsQueue) == 1 }, "missing queued work")
			pending, err := d.PauseForCommit()
			a.NoError(err)
			_, err = pending.Install([32]byte{1}, c.knock)
			a.NoError(err)
			unblock()
			cookieBarrier(t, c, 3)
			a.Zero(s.pathCount())
			a.Zero(s.Stats().KnockFail)
		})
	}
}

func TestDirectGuardBeforeCleanup(t *testing.T) {
	for i, label := range []string{"owner", "pair", "listener"} {
		t.Run(label, func(t *testing.T) {
			a := require.New(t)
			signals := [3]chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
			g := DirectGuard{signals[0], signals[1], signals[2]}
			n := udptest.New()
			pc, err := n.Listen("203.0.113.10:0")
			a.NoError(err)
			addr := netip.MustParseAddr(directIP)
			key := bytes.Repeat([]byte{2}, 32)
			gen := [32]byte{1}
			s, d, err := g.NewBoundPair(pc, Config{Clock: testClock()}, addr, gen, key)
			a.NoError(err)
			defer s.Close()
			c := newRawClient(t, n, directIP, listenAddr(s))
			c.knock = key
			c.data(c.establish(1), 1, []byte("accepted"))
			p := acceptWithin(t, s)
			defer p.Close()
			a.True(d.Permits(p))
			c.data(c.establish(2), 1, []byte("pending"))
			eventually(t, func() bool { return s.queuedCount() == 1 }, "handoff not queued")
			// No watcher or server shutdown is required to stop admission.
			close(signals[i])
			a.False(d.Permits(p))
			s.mu.Lock()
			q, stale := s.popLocked()
			s.mu.Unlock()
			a.NotNil(q)
			defer q.Close()
			a.True(stale)
			_, _, err = g.NewBoundPair(pc, Config{}, addr, gen, key)
			a.ErrorIs(err, ErrPolicy)
		})
	}
}

func TestDirectRejectsClosingHandoff(t *testing.T) {
	a := require.New(t)
	n := udptest.New()
	s, first := firstListener(t, n, Config{})
	c := newRawClient(t, n, directIP, listenAddr(s))
	rp := c.establish(1)
	c.data(rp, 1, []byte("queued"))
	p := acceptWithin(t, s)
	a.True(first.Permits(p))

	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var blocked atomic.Bool
	n.SetFilter(func(from, to netip.AddrPort, pkt []byte) int {
		if from == c.server && isCloseFor(pkt, rp) && blocked.CompareAndSwap(false, true) {
			close(reached)
			<-release
		}
		return 1
	})
	done := make(chan error, 1)
	go func() { done <- p.Close() }()
	select {
	case <-reached:
	case <-time.After(time.Second):
		t.Fatal("did not reach CLOSE")
	}
	a.Equal(1, s.pathCount())
	a.False(first.Permits(p))
	unblock()
	a.NoError(<-done)
	a.Zero(s.pathCount())
}

func FuzzDirectRevisions(f *testing.F) {
	f.Add([]byte{0, 4, 0, 2, 1, 5, 0, 3, 4})
	f.Add([]byte{0, 3, 4, 2, 1, 3, 5, 4, 2, 0, 2})
	f.Fuzz(func(t *testing.T, steps []byte) {
		s := &Server{policy: policy{stamp: new(stamp)}}
		current := Direct{s, s.policy.stamp}
		var stale Direct
		var gen [32]byte
		var key [32]byte
		for i, action := range steps[:min(len(steps), 64)] {
			before := current
			var next Direct
			var err error
			switch action % 6 {
			case 0:
				next, err = current.PauseForCommit()
			case 1:
				next, err = current.Suspend()
			case 2:
				g, k := [32]byte{byte(i + 1)}, [32]byte{byte(i + 2)}
				next, err = current.Install(g, k[:])
				if err == nil {
					gen, key = g, k
				}
			case 3:
				next, err = current.Install([32]byte{}, nil)
				if err == nil || errors.Is(err, ErrPolicy) && s.policy.phase != installing {
					t.Fatal("failed replacement did not stay blocked")
				}
			case 4:
				next, err = current.Abort()
			case 5:
				next, err = current.Resume(gen, key[:])
			}
			if err == nil {
				if next == current || next.stamp == nil {
					t.Fatal("successful transition reused a revision")
				}
				current, stale = next, before
			}
			if _, err := stale.PauseForCommit(); !errors.Is(err, ErrRevision) {
				t.Fatal("stale revision changed admission")
			}
			if !current.currentLocked() || gen != s.policy.generation {
				t.Fatal("lost current generation or revision")
			}
			if gen != ([32]byte{}) && !bytes.Equal(s.knock, key[:]) {
				t.Fatal("paired listener lost its knock requirement")
			}
		}
	})
}

func TestDirectLiveSocket(t *testing.T) {
	a := require.New(t)
	listen := func() net.PacketConn {
		pc, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
		a.NoError(err)
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	s, first, err := NewFirstContact(listen(), Config{}, netip.MustParseAddr("127.0.0.1"))
	a.NoError(err)
	t.Cleanup(func() { _ = s.Close() })
	addr := listenAddr(s)
	open := func(key []byte, d Direct) (*Path, *Path) {
		client, err := Dial(testCtx(t, 3*time.Second), listen(), addr, Config{KnockKey: key})
		a.NoError(err)
		t.Cleanup(func() { _ = client.Close() })
		client.Start()
		write(t, client, []byte("hello"))
		p := acceptWithin(t, s)
		t.Cleanup(func() { _ = p.Close() })
		p.Start()
		a.True(d.Permits(p))
		a.False(d.Permits(client))
		a.Equal([]byte("hello"), readWithin(t, p).data)
		return client, p
	}
	c, p := open(nil, first)
	// Use real sockets here. In particular, a short receive buffer on
	// Windows can turn a large datagram into a socket read error.
	other := listen()
	before := s.Stats()
	for _, size := range []int{MaxDatagram + 1, 1501, 8192} {
		n, err := other.WriteTo(rawData(1, size), net.UDPAddrFromAddrPort(addr))
		a.NoError(err)
		a.Equal(size, n)
	}
	a.Eventually(func() bool {
		return s.Stats().Malformed == before.Malformed+3
	}, 3*time.Second, time.Millisecond)
	a.Equal(before.ReadErrors, s.Stats().ReadErrors)
	write(t, c, []byte("after oversized datagrams"))
	a.Equal([]byte("after oversized datagrams"), readWithin(t, p).data)
	pending, err := first.PauseForCommit()
	a.NoError(err)
	a.False(first.Permits(p))
	write(t, c, []byte("paused"))
	a.Equal([]byte("paused"), readWithin(t, p).data)
	key := bytes.Repeat([]byte{8}, 32)
	active, err := pending.Install([32]byte{7}, key)
	a.NoError(err)
	a.Equal(addr, listenAddr(s))
	a.False(active.Permits(p), "a new revision cannot inherit an old handoff")
	keyed, current := open(key, active)
	a.False(first.Permits(current))
	write(t, p, []byte("paired"))
	a.Equal([]byte("paired"), readWithin(t, c).data)

	paused, err := active.Suspend()
	a.NoError(err)
	a.False(active.Permits(current))
	a.False(paused.Permits(current))
	write(t, keyed, []byte("suspended"))
	a.Equal([]byte("suspended"), readWithin(t, current).data)
	resumed, err := paused.Resume([32]byte{7}, key)
	a.NoError(err)
	a.False(resumed.Permits(current))
	second, final := open(key, resumed)
	a.NoError(s.Close())
	a.False(resumed.Permits(final))
	write(t, final, []byte("listener closed"))
	a.Equal([]byte("listener closed"), readWithin(t, second).data)
}

func TestDirectKeyAndSourceChecks(t *testing.T) {
	a := require.New(t)
	n := udptest.New()
	var calls atomic.Int32
	var deny atomic.Bool
	s, first := firstListener(t, n, Config{Clock: testClock(), Allow: func(netip.AddrPort) bool {
		calls.Add(1)
		return !deny.Load()
	}})
	c := newRawClient(t, n, directIP, listenAddr(s))
	other := newRawClient(t, n, directIP, listenAddr(s))
	wrong := newRawClient(t, n, "198.51.100.22", listenAddr(s))
	key := bytes.Repeat([]byte{8}, 32)
	cookie := cookieBarrier(t, c, 1)
	pending, err := first.PauseForCommit()
	a.NoError(err)
	_, err = pending.Install([32]byte{1}, key)
	a.NoError(err)
	c.knock, other.knock, wrong.knock = key, key, key

	pub := newPrivate(t).PublicKey().Bytes()
	for _, k := range [][]byte{nil, bytes.Repeat([]byte{7}, 32)} {
		c.send(encodeHello(1, k))
		c.send(encodeInit(1, cookie, pub, k))
	}
	cookieBarrier(t, c, 2)
	a.Equal(uint64(4), s.Stats().KnockFail)
	a.Equal(int32(2), calls.Load())
	a.Zero(s.Stats().BadCookie)
	a.Zero(s.pathCount())

	wrong.send(encodeHello(3, key))
	wrong.send(encodeInit(3, cookie, pub, key))
	eventually(t, func() bool { return s.Stats().Filtered == 2 }, "wrong IP allowed")
	a.Equal(int32(2), calls.Load())
	deny.Store(true)
	c.send(encodeHello(4, key))
	c.send(encodeInit(1, cookie, pub, key))
	eventually(t, func() bool { return s.Stats().Filtered == 4 }, "source filter lost")
	deny.Store(false)
	cookieBarrier(t, c, 5)
	a.Equal(int32(5), calls.Load())
	other.establish(6)
	a.Equal(1, s.pathCount(), "the expected peer may change ports")
}

func TestDirectPauseDetachesPendingAndBlocksOldRetry(t *testing.T) {
	a := require.New(t)
	n := udptest.New()
	s, d := firstListener(t, n, Config{
		Clock: testClock(), Limits: Limits{MaxPaths: 3, MaxPending: 2, MaxPendingPerSource: 2},
	})
	c := newRawClient(t, n, directIP, listenAddr(s))
	// Retain the exact INIT to retry against an ACCEPTED entry.
	cookie := cookieBarrier(t, c, 1)
	priv := newPrivate(t)
	pub := priv.PublicKey().Bytes()
	init := encodeInit(1, cookie, pub, nil)
	c.send(init)
	pkt, ok := c.accept(1, time.Second)
	a.True(ok)
	m, err := parseAccept(pkt)
	a.NoError(err)
	keys, err := clientKeys(priv, cookie, pkt, m)
	a.NoError(err)
	live := rawPath{keys, 1, m.sid}
	c.data(live, 1, []byte("live"))
	accepted := acceptWithin(t, s)
	t.Cleanup(func() { _ = accepted.Close() })
	a.True(d.Permits(accepted))
	c.send(init)
	retry, ok := c.next(time.Second)
	a.True(ok)
	a.Equal(pkt, retry)

	queued := c.establish(2)
	c.data(queued, 1, []byte("queued"))
	half := c.establish(3)
	eventually(t, func() bool { return s.queuedCount() == 1 }, "not queued")
	pending, err := d.PauseForCommit()
	a.NoError(err)
	for _, v := range []rawPath{queued, half} {
		for range 2 {
			pkt, ok := c.next(time.Second)
			a.True(ok)
			a.True(isCloseFor(pkt, v))
		}
	}
	a.Equal(1, s.pathCount())
	a.Zero(s.queuedCount())
	a.Zero(s.Stats().Evicted)
	a.Equal(uint64(4), s.Stats().CloseSent)
	c.data(half, 1, []byte("late"))
	c.data(queued, 2, []byte("late"))
	eventually(t, func() bool { return s.Stats().NoPath == 2 }, "old path still routed")

	c.knock = bytes.Repeat([]byte{3}, 32)
	active, err := pending.Install([32]byte{1}, c.knock)
	a.NoError(err)
	c.send(init)
	c.send(encodeInit(1, cookie, pub, c.knock))
	cookieBarrier(t, c, 4)
	a.Equal(uint64(1), s.Stats().KnockFail)
	a.False(active.Permits(accepted))
	for _, id := range []uint32{5, 6} {
		p := c.establish(id)
		c.data(p, 1, []byte("new"))
	}
	for _, id := range []uint32{5, 6} {
		p := acceptWithin(t, s)
		t.Cleanup(func() { _ = p.Close() })
		a.Equal(id, p.Conv())
		a.True(active.Permits(p))
	}
	a.Equal(3, s.pathCount())
	a.Zero(s.Stats().PathsFull)
}

func TestDirectPauseDuringEviction(t *testing.T) {
	a := require.New(t)
	n := udptest.New()
	s, d := firstListener(t, n, Config{Clock: testClock(), Limits: Limits{MaxPaths: 1}})
	c := newRawClient(t, n, directIP, listenAddr(s))
	old := c.establish(1)
	cookie := cookieBarrier(t, c, 2)
	// Delay the old victim's first CLOSE after the new path was inserted,
	// before the worker has dispatched its ACCEPT.
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var blocked atomic.Bool
	var accepts atomic.Int32
	n.SetFilter(func(from, to netip.AddrPort, pkt []byte) int {
		if from == c.server {
			if isCloseFor(pkt, old) && blocked.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
			if pkt[0] == typeAccept {
				accepts.Add(1)
			}
		}
		return 1
	})
	c.send(encodeInit(2, cookie, newPrivate(t).PublicKey().Bytes(), nil))
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("eviction did not reach CLOSE")
	}
	paused, err := d.PauseForCommit()
	a.NoError(err)
	a.Zero(s.pathCount())
	c.knock = bytes.Repeat([]byte{5}, 32)
	_, err = paused.Install([32]byte{2}, c.knock)
	a.NoError(err)
	unblock()
	_, ok := c.cookie(3)
	a.True(ok)
	a.Zero(accepts.Load())
	a.Equal(uint64(4), s.Stats().CloseSent)
	a.Equal(uint64(1), s.Stats().Evicted)
}

func TestDirectConcurrentRevisions(t *testing.T) {
	a := require.New(t)
	n := udptest.New()
	s, first := firstListener(t, n, Config{})
	type result struct {
		next Direct
		err  error
		gen  byte
	}
	// Only one caller can consume the current revision.
	race := func(op func(byte) (Direct, error)) result {
		results := make(chan result, 2)
		start := make(chan struct{})
		for _, i := range []byte{1, 2} {
			go func() {
				<-start
				next, err := op(i)
				results <- result{next, err, i}
			}()
		}
		close(start)
		winner, loser := <-results, <-results
		if winner.err != nil {
			winner, loser = loser, winner
		}
		a.NoError(winner.err)
		a.ErrorIs(loser.err, ErrRevision)
		a.Zero(loser.next)
		return winner
	}
	pause := race(func(byte) (Direct, error) { return first.PauseForCommit() })
	install := race(func(i byte) (Direct, error) {
		return pause.next.Install([32]byte{i}, bytes.Repeat([]byte{i}, 32))
	})
	c := newRawClient(t, n, directIP, listenAddr(s))
	c.knock = bytes.Repeat([]byte{install.gen}, 32)
	cookieBarrier(t, c, 1)
	a.Equal([32]byte{install.gen}, s.policy.generation)
}

func TestDirectPauseRacesAccept(t *testing.T) {
	a := require.New(t)
	for range 16 {
		n := udptest.New()
		s, first := firstListener(t, n, Config{Clock: testClock()})
		c := newRawClient(t, n, directIP, listenAddr(s))
		path := c.establish(1)
		c.data(path, 1, []byte("queued"))
		eventually(t, func() bool { return s.queuedCount() == 1 }, "not queued")
		accepted := make(chan *Path, 1)
		failed := make(chan error, 1)
		go func() {
			p, err := s.Accept()
			if err != nil {
				failed <- err
			} else {
				accepted <- p
			}
		}()
		paused, err := first.PauseForCommit()
		a.NoError(err)
		keyed, err := paused.Install([32]byte{3}, bytes.Repeat([]byte{3}, 32))
		a.NoError(err)
		a.NoError(s.Close())
		select {
		case err := <-failed:
			a.ErrorIs(err, ErrListenerClosed)
			a.Equal(uint64(2), s.Stats().CloseSent)
		case p := <-accepted:
			a.False(first.Permits(p))
			a.False(keyed.Permits(p))
			a.Zero(s.Stats().CloseSent)
			a.NoError(p.Close())
		case <-time.After(time.Second):
			t.Fatal("Accept blocked after close")
		}
	}
}

// BenchmarkDirectPause includes removing pending paths and sending both
// CLOSEs over an in-memory socket. The global case assumes a deployment
// with per-source and per-network caps disabled.
func BenchmarkDirectPause(b *testing.B) {
	for _, tc := range []struct {
		name           string
		total, pending int
	}{
		{"source", defaultPathsPerSource, defaultPendingPerSource},
		{"global", defaultMaxPaths, defaultMaxPending},
	} {
		b.Run(tc.name, func(b *testing.B) {
			a := require.New(b)
			n := udptest.New()
			pc, err := n.Listen("203.0.113.10:0")
			a.NoError(err)
			b.Cleanup(func() { _ = pc.Close() })
			s := &Server{
				pc: pc, policy: policy{stamp: new(stamp)},
				byID: make(map[uint32]*Path), byInit: make(map[initKey]*Path),
				sources: make(map[string]int), networks: make(map[string]int),
				pendingFrom: make(map[string]int),
			}
			current := Direct{s, s.policy.stamp}
			src := netip.MustParseAddrPort(directIP + ":4433")
			keys := testAEAD(b)
			add := func(i int, state pathState) {
				id := uint32(i + 1)
				p := newPath(roleServer, pc, &s.stats, src, id, id, keys)
				p.entry = &serverEntry{
					srv: s, stamp: s.policy.stamp, source: "a", network: "n", state: state,
				}
				s.insertLocked(p, testEpoch)
				switch state {
				case stateAccepted:
					s.dropPendingLocked(p.entry)
					s.accepted++
				case stateQueued:
					s.acceptList = append(s.acceptList, p)
				case stateHalfOpen:
					// In the path tables only.
				}
			}
			for i := range tc.total - tc.pending {
				add(i, stateAccepted)
			}
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				for i := tc.total - tc.pending; i < tc.total; i++ {
					state := stateQueued
					if i%2 == 0 {
						state = stateHalfOpen
					}
					add(i, state)
				}
				before := s.stats.CloseSent.Load()
				b.StartTimer()
				paused, err := current.PauseForCommit()
				b.StopTimer()
				a.NoError(err)
				a.Equal(uint64(2*tc.pending), s.stats.CloseSent.Load()-before)
				a.Len(s.paths, tc.total-tc.pending)
				a.Len(s.byID, tc.total-tc.pending)
				a.Len(s.byInit, tc.total-tc.pending)
				a.Empty(s.acceptList)
				a.Zero(s.pending)
				a.Empty(s.pendingFrom)
				current, err = paused.Abort()
				a.NoError(err)
				b.StartTimer()
			}
		})
	}
}
