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

	queueSize  = 256
	pathSize   = 1500
	errorBurst = 64
)

var socketGeneration atomic.Uint64

type datagram struct {
	redacted
	from netip.AddrPort
	data []byte
}

// Only waiters allocate a notification channel. A wakeup never
// transfers ownership of a packet or grants permission to write.
type readSignal struct{ wake chan struct{} }

func (s *readSignal) listen() <-chan struct{} {
	if s.wake == nil {
		s.wake = make(chan struct{})
	}
	return s.wake
}

func (s *readSignal) notify() {
	if s.wake != nil {
		close(s.wake)
		s.wake = nil
	}
}

type packetQueue struct {
	readSignal
	items       [queueSize]datagram
	head, count int
	drops       uint64
}

func (q *packetQueue) push(from netip.AddrPort, raw []byte) {
	if q.count == len(q.items) {
		q.drops++
		return
	}
	data := make([]byte, len(raw))
	copy(data, raw)
	q.items[(q.head+q.count)%len(q.items)] = datagram{from: from, data: data}
	q.count++
	q.notify()
}

func (q *packetQueue) pop() datagram {
	d := q.items[q.head]
	q.items[q.head] = datagram{}
	q.head = (q.head + 1) % len(q.items)
	q.count--
	return d
}

type socketStats struct {
	readErrors, invalidBroker, oversize, pathDrops, brokerDrops uint64
}

// One endpoint owns the only reader. The path view has no access to
// broker datagrams or the underlying socket's read deadline.
type socketEndpoint struct {
	redacted
	pc                                  net.PacketConn
	stop, done                          chan struct{}
	closeErr                            error
	writeWait                           readSignal
	readDL, writeDL                     time.Time
	route                               wireRoute
	path, broker                        packetQueue
	readErrors, invalidBroker, oversize uint64
	once                                sync.Once
	mu                                  sync.Mutex
	closed, writing, pathWrite          bool
}

type packetConn struct{ endpoint *socketEndpoint }

var _ net.PacketConn = packetConn{}

func (e *socketEndpoint) PacketConn() net.PacketConn {
	return packetConn{endpoint: e}
}

func udpAddress(addr net.Addr) (netip.AddrPort, bool) {
	a, ok := addr.(*net.UDPAddr)
	if !ok || a == nil || a.Port < 0 || a.Port > 65535 || a.Zone != "" {
		return netip.AddrPort{}, false
	}
	ip := a.AddrPort().Addr().Unmap()
	return netip.AddrPortFrom(ip, uint16(a.Port)), ip.Is4()
}

func newEndpoint(
	conn *net.UDPConn, remote netip.AddrPort,
) (*socketEndpoint, error) {
	if conn == nil || conn.RemoteAddr() != nil {
		return nil, errSource
	}
	return openEndpoint(conn, remote, pause)
}

// The abstract socket and pause allow deterministic delivery and
// transient-error tests. Ownership transfers only on success.
func openEndpoint(
	pc net.PacketConn, remote netip.AddrPort,
	pause func(<-chan struct{}, time.Duration) bool,
) (*socketEndpoint, error) {
	local, ok := udpAddress(pc.LocalAddr())
	ip := remote.Addr().Unmap()
	if !ok || local.Port() == 0 || !ip.Is4() || remote.Port() == 0 ||
		!ip.IsGlobalUnicast() && !ip.IsLoopback() {
		return nil, errSource
	}
	remote = netip.AddrPortFrom(ip, remote.Port())
	if remote == local {
		return nil, errSource
	}
	var generation uint64
	for {
		old := socketGeneration.Load()
		if old == ^uint64(0) {
			return nil, errExhausted
		}
		generation = old + 1
		if socketGeneration.CompareAndSwap(old, generation) {
			break
		}
	}
	if err := pc.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	e := &socketEndpoint{
		pc: pc, stop: make(chan struct{}), done: make(chan struct{}),
		route: wireRoute{local: local, remote: remote, socket: generation},
	}
	go e.readLoop(pause)
	return e, nil
}

func pause(stop <-chan struct{}, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-stop:
		return false
	}
}

func (e *socketEndpoint) readLoop(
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
			streak = min(errorBurst, streak+1)
			if streak == errorBurst {
				delay = min(time.Second, max(5*time.Millisecond, delay*2))
				if !pause(e.stop, delay) {
					return
				}
			}
			continue
		}
		streak, delay = 0, 0
		if src, ok := udpAddress(addr); ok {
			e.enqueue(src, buf[:n])
		}
		e.mu.Unlock()
	}
}

// Called under mu. KBRK belongs exclusively to the broker, including
// unsupported versions. Envelope checks do not authenticate a sender.
func (e *socketEndpoint) enqueue(src netip.AddrPort, raw []byte) {
	switch {
	case len(raw) >= 4 && string(raw[:4]) == "KBRK":
		p, err := parse(raw)
		if src != e.route.remote || err != nil ||
			(p.kind != kindCookie && p.kind != kindServer &&
				p.kind != kindReady && p.kind != kindRecord) {
			e.invalidBroker++
			return
		}
		e.broker.push(src, raw)
	case len(raw) > pathSize:
		e.oversize++
	default:
		e.path.push(src, raw)
	}
}

func (e *socketEndpoint) stats() socketStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return socketStats{
		readErrors: e.readErrors, invalidBroker: e.invalidBroker,
		oversize: e.oversize, pathDrops: e.path.drops, brokerDrops: e.broker.drops,
	}
}

// Recheck closure, time and ownership under the lock after every wake,
// including when a deadline changes while a timer fires.
func wait(ctx context.Context, wake <-chan struct{}, dl time.Time) {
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

func deadlineExpired(dl time.Time) bool {
	return !dl.IsZero() && !time.Now().Before(dl)
}

func (e *socketEndpoint) receive(
	ctx context.Context, q *packetQueue,
) (datagram, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for {
		if e.closed {
			return datagram{}, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return datagram{}, err
		}
		var dl time.Time
		if q == &e.path {
			dl = e.readDL
			if deadlineExpired(dl) {
				return datagram{}, os.ErrDeadlineExceeded
			}
		}
		if q.count > 0 {
			return q.pop(), nil
		}
		wake := q.listen()
		e.mu.Unlock()
		wait(ctx, wake, dl)
		e.mu.Lock()
	}
}

func (e *socketEndpoint) readBroker(ctx context.Context) (datagram, error) {
	return e.receive(ctx, &e.broker)
}

func (p packetConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	e := p.endpoint
	d, err := e.receive(context.Background(), &e.path)
	if err != nil {
		return 0, nil, err
	}
	return copy(buf, d.data), net.UDPAddrFromAddrPort(d.from), nil
}

func (p packetConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(p.endpoint.route.local)
}

// A reader detecting socket loss must never try to join itself.
func (e *socketEndpoint) shutdown() {
	e.once.Do(func() {
		e.mu.Lock()
		e.closed = true
		close(e.stop)
		e.writeWait.notify()
		for _, q := range []*packetQueue{&e.path, &e.broker} {
			q.notify()
			clear(q.items[:])
			q.count = 0
		}
		e.mu.Unlock()
		e.closeErr = e.pc.Close()
	})
}

func (e *socketEndpoint) Close() error {
	e.shutdown()
	<-e.done
	return e.closeErr
}

func (p packetConn) Close() error { return p.endpoint.Close() }
