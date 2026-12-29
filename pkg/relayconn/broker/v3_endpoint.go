package broker

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Read a full IPv4 datagram before enforcing protocol limits.
	readBufSize = 64 << 10

	v3QueueSize  = 256
	v3PathSize   = 1500
	v3ErrorBurst = 64
)

var socketGenerationV3 atomic.Uint64

type v3Datagram struct {
	v3Redacted
	from netip.AddrPort
	data []byte
}

// Only waiters allocate a notification channel. A wakeup never
// transfers ownership of a packet or grants permission to write.
type v3Signal struct{ wake chan struct{} }

func (s *v3Signal) listen() <-chan struct{} {
	if s.wake == nil {
		s.wake = make(chan struct{})
	}
	return s.wake
}

func (s *v3Signal) notify() {
	if s.wake != nil {
		close(s.wake)
		s.wake = nil
	}
}

type v3Queue struct {
	v3Signal
	items       [v3QueueSize]v3Datagram
	head, count int
	drops       uint64
}

func (q *v3Queue) push(from netip.AddrPort, raw []byte) {
	if q.count == len(q.items) {
		q.drops++
		return
	}
	data := make([]byte, len(raw))
	copy(data, raw)
	q.items[(q.head+q.count)%len(q.items)] = v3Datagram{from: from, data: data}
	q.count++
	q.notify()
}

func (q *v3Queue) pop() v3Datagram {
	d := q.items[q.head]
	q.items[q.head] = v3Datagram{}
	q.head = (q.head + 1) % len(q.items)
	q.count--
	return d
}

type v3SocketStats struct {
	readErrors, invalidBroker, oversize, pathDrops, brokerDrops uint64
}

// One endpoint owns the only reader. The path view has no access to
// broker datagrams or the underlying socket's read deadline.
type v3Endpoint struct {
	v3Redacted
	pc                                  net.PacketConn
	stop, done                          chan struct{}
	closeErr                            error
	writeWait                           v3Signal
	readDL, writeDL                     time.Time
	route                               v3Route
	path, broker                        v3Queue
	readErrors, invalidBroker, oversize uint64
	once                                sync.Once
	mu                                  sync.Mutex
	closed, writing, pathWrite          bool
}

type v3PacketConn struct{ endpoint *v3Endpoint }

var _ net.PacketConn = v3PacketConn{}

func (e *v3Endpoint) PacketConn() net.PacketConn {
	return v3PacketConn{endpoint: e}
}

func udpAddressV3(addr net.Addr) (netip.AddrPort, bool) {
	a, ok := addr.(*net.UDPAddr)
	if !ok || a == nil || a.Port < 0 || a.Port > 65535 || a.Zone != "" {
		return netip.AddrPort{}, false
	}
	ip := a.AddrPort().Addr().Unmap()
	return netip.AddrPortFrom(ip, uint16(a.Port)), ip.Is4()
}

func newEndpointV3(
	conn *net.UDPConn, remote netip.AddrPort,
) (*v3Endpoint, error) {
	if conn == nil || conn.RemoteAddr() != nil {
		return nil, errV3Source
	}
	return openEndpointV3(conn, remote, pauseV3)
}

// The abstract socket and pause allow deterministic delivery and
// transient-error tests. Ownership transfers only on success.
func openEndpointV3(
	pc net.PacketConn, remote netip.AddrPort,
	pause func(<-chan struct{}, time.Duration) bool,
) (*v3Endpoint, error) {
	local, ok := udpAddressV3(pc.LocalAddr())
	ip := remote.Addr().Unmap()
	if !ok || local.Port() == 0 || !ip.Is4() || remote.Port() == 0 ||
		!ip.IsGlobalUnicast() && !ip.IsLoopback() {
		return nil, errV3Source
	}
	remote = netip.AddrPortFrom(ip, remote.Port())
	if remote == local {
		return nil, errV3Source
	}
	var generation uint64
	for {
		old := socketGenerationV3.Load()
		if old == ^uint64(0) {
			return nil, errV3Exhausted
		}
		generation = old + 1
		if socketGenerationV3.CompareAndSwap(old, generation) {
			break
		}
	}
	if err := pc.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	e := &v3Endpoint{
		pc: pc, stop: make(chan struct{}), done: make(chan struct{}),
		route: v3Route{local: local, remote: remote, socket: generation},
	}
	go e.readLoop(pause)
	return e, nil
}

func pauseV3(stop <-chan struct{}, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-stop:
		return false
	}
}

func (e *v3Endpoint) readLoop(
	pause func(<-chan struct{}, time.Duration) bool,
) {
	defer close(e.done)
	buf := make([]byte, readBufSize)
	streak := 0
	var delay time.Duration
	for {
		n, addr, err := e.pc.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			e.shutdown()
			return
		}
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			return
		}
		if err != nil {
			e.readErrors++
			e.mu.Unlock()
			streak = min(v3ErrorBurst, streak+1)
			if streak == v3ErrorBurst {
				delay = min(time.Second, max(5*time.Millisecond, delay*2))
				if !pause(e.stop, delay) {
					return
				}
			}
			continue
		}
		streak, delay = 0, 0
		if src, ok := udpAddressV3(addr); ok {
			e.enqueue(src, buf[:n])
		}
		e.mu.Unlock()
	}
}

// Called under mu. KBRK belongs exclusively to the broker, including
// unsupported versions. Envelope checks do not authenticate a sender.
func (e *v3Endpoint) enqueue(src netip.AddrPort, raw []byte) {
	switch {
	case len(raw) >= 4 && string(raw[:4]) == "KBRK":
		p, err := parseV3(raw)
		if src != e.route.remote || err != nil ||
			(p.kind != v3Cookie && p.kind != v3Server &&
				p.kind != v3Ready && p.kind != v3Record) {
			e.invalidBroker++
			return
		}
		e.broker.push(src, raw)
	case len(raw) > v3PathSize:
		e.oversize++
	default:
		e.path.push(src, raw)
	}
}

func (e *v3Endpoint) stats() v3SocketStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return v3SocketStats{
		readErrors: e.readErrors, invalidBroker: e.invalidBroker,
		oversize: e.oversize, pathDrops: e.path.drops, brokerDrops: e.broker.drops,
	}
}

// Recheck closure, time and ownership under the lock after every wake,
// including when a deadline changes while a timer fires.
func waitV3(ctx context.Context, wake <-chan struct{}, dl time.Time) {
	var timed <-chan time.Time
	if !dl.IsZero() {
		timer := time.NewTimer(time.Until(dl))
		defer timer.Stop()
		timed = timer.C
	}
	select {
	case <-ctx.Done():
	case <-wake:
	case <-timed:
	}
}

func expiredV3(dl time.Time) bool {
	return !dl.IsZero() && !time.Now().Before(dl)
}

func (e *v3Endpoint) receive(
	ctx context.Context, q *v3Queue,
) (v3Datagram, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for {
		if e.closed {
			return v3Datagram{}, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return v3Datagram{}, err
		}
		var dl time.Time
		if q == &e.path {
			dl = e.readDL
			if expiredV3(dl) {
				return v3Datagram{}, os.ErrDeadlineExceeded
			}
		}
		if q.count > 0 {
			return q.pop(), nil
		}
		wake := q.listen()
		e.mu.Unlock()
		waitV3(ctx, wake, dl)
		e.mu.Lock()
	}
}

func (e *v3Endpoint) readBroker(ctx context.Context) (v3Datagram, error) {
	return e.receive(ctx, &e.broker)
}

func (p v3PacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	e := p.endpoint
	d, err := e.receive(context.Background(), &e.path)
	if err != nil {
		return 0, nil, err
	}
	return copy(buf, d.data), net.UDPAddrFromAddrPort(d.from), nil
}

func (p v3PacketConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(p.endpoint.route.local)
}

// A reader detecting socket loss must never try to join itself.
func (e *v3Endpoint) shutdown() {
	e.once.Do(func() {
		e.mu.Lock()
		e.closed = true
		close(e.stop)
		e.writeWait.notify()
		for _, q := range []*v3Queue{&e.path, &e.broker} {
			q.notify()
			clear(q.items[:])
			q.count = 0
		}
		e.mu.Unlock()
		e.closeErr = e.pc.Close()
	})
}

func (e *v3Endpoint) Close() error {
	e.shutdown()
	<-e.done
	return e.closeErr
}

func (p v3PacketConn) Close() error { return p.endpoint.Close() }
