//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func testBrokerDispatch(t testing.TB) V3TestBrokerListener {
	t.Helper()
	a := require.New(t)
	pc, err := udptest.New().Listen("192.0.2.33:9432")
	a.NoError(err)
	l, err := V3TestListenBroker(pc)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(l.Close()) })
	return l
}

func testListeningMatch(t testing.TB) V3TestBrokerMatch {
	t.Helper()
	m := brokerMatchExample(V3TestBrokerListen)
	m.owner, m.Attempt = new(byte), brokerWitness(t)
	return m
}

func TestBrokerPeerDispatch(t *testing.T) {
	a := require.New(t)
	l := testBrokerDispatch(t)
	d := l.dispatch
	peer := netip.MustParseAddrPort("192.0.2.12:9472")
	from := netip.AddrPortFrom(peer.Addr(), 9473)
	pipe := func(m V3TestBrokerMatch, addr netip.AddrPort) (brokerStream, net.Conn) {
		c, s := net.Pipe()
		t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
		stream, err := testBrokerStream(m, addr, s, time.Now())
		a.NoError(err)
		return stream, c
	}
	closed := func(c net.Conn) {
		buf := make([]byte, 1)
		_, err := c.Read(buf)
		a.ErrorIs(err, io.EOF)
	}
	one, two := testListeningMatch(t), testListeningMatch(t)
	two.owner = one.owner
	w1, err := l.prepare(one, peer)
	a.NoError(err)
	w2, err := l.prepare(two, peer)
	a.NoError(err)
	_, err = l.prepare(one, peer)
	a.ErrorIs(err, ErrAssociation)
	_, err = l.Accept()
	a.ErrorIs(err, ErrAssociation)
	s, c := pipe(two, from)
	d.offer(brokerWaitKey{attempt: two.Attempt}, s, nil)
	select {
	case <-w1.ready:
		t.Fatal("other order woke")
	default:
	}
	extra, duplicate := pipe(two, from)
	d.offer(brokerWaitKey{attempt: two.Attempt}, extra, nil)
	closed(duplicate)
	_, err = d.take(w1, context.Canceled)
	a.ErrorIs(err, context.Canceled)
	late, remote := pipe(one, from)
	d.offer(brokerWaitKey{attempt: one.Attempt}, late, nil)
	closed(remote)
	<-w2.ready
	got, err := d.take(w2, nil)
	a.NoError(err)
	a.Same(s.wire.Conn, got.wire.Conn)
	_, err = d.take(w2, nil)
	a.ErrorIs(err, ErrAssociation)
	a.NoError(got.wire.Close())
	closed(c)
	fail := errors.New("KCP setup failed")
	w, err := l.prepare(testListeningMatch(t), peer)
	a.NoError(err)
	d.offer(w.match.origin.waiter(), brokerStream{}, fail)
	<-w.ready
	_, err = d.take(w, nil)
	a.ErrorIs(err, fail)
	for _, change := range []string{"source", "registration", "attempt", "match", "owner", "expectation", "cancel"} {
		m := testListeningMatch(t)
		m.Expected = freshKey(t).Identity()
		w, err := l.prepare(m, peer)
		a.NoError(err)
		bad, src := m, from
		var cause error
		switch change {
		case "source":
			src = netip.MustParseAddrPort("192.0.2.13:9473")
		case "registration":
			bad.Reference[0]++
		case "attempt":
			bad.Attempt = two.Attempt
		case "match":
			bad.Match[1]++
		case "owner":
			bad.owner = two.owner
		case "expectation":
			bad.Expected = freshKey(t).Identity()
		case "cancel":
			cause = context.Canceled
		}
		s, conn := pipe(bad, src)
		d.offer(brokerWaitKey{attempt: m.Attempt}, s, nil)
		_, err = d.take(w, cause)
		if cause == nil {
			a.ErrorIs(err, ErrAssociation)
		} else {
			a.ErrorIs(err, cause)
		}
		closed(conn)
	}
	a.Empty(d.waiting)
}

func TestBrokerPeerDispatchBound(t *testing.T) {
	a := require.New(t)
	l := testBrokerDispatch(t)
	from := netip.MustParseAddrPort("192.0.2.12:9472")
	var waiters []*brokerWait
	for range maxBrokerSetups {
		w, err := l.prepare(testListeningMatch(t), from)
		a.NoError(err)
		waiters = append(waiters, w)
	}
	_, err := l.prepare(testListeningMatch(t), from)
	a.ErrorIs(err, ErrAdmission)
	a.NoError(l.Close())
	<-l.dispatch.done
	for _, w := range waiters {
		<-w.ready
		_, err = l.dispatch.take(w, nil)
		a.ErrorIs(err, ErrShutdown)
	}
	a.Empty(l.dispatch.waiting)
	_, err = l.prepare(testListeningMatch(t), from)
	a.ErrorIs(err, ErrShutdown)
}

func TestBrokerPeerCancelWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := testBrokerDispatch(t)
		p := openBrokerFixture(t)
		start := time.Now()
		end := start.Add(10 * time.Second)
		other := freshKey(t).Identity()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		startWait := func(source string) (V3TestPeerOrder, <-chan error) {
			peer := netip.MustParseAddrPort(source)
			q, m := p.ticket(t, ctx, listener, other, refuseBrokerPeer)
			done := make(chan error, 1)
			go func() {
				_, err := q.Accept(l, m, peer, end, func(ctx context.Context, frozen V3TestBrokerMatch) (udppath.BrokerSlot, error) {
					life := udppath.BrokerLifetime{Canceled: ctx.Done(), Channel: make(chan struct{}), Grant: make(chan struct{})}
					return l.Install(frozen, peer, start, end, life)
				})
				done <- err
			}()
			return q, done
		}
		waiting := func() int {
			d := l.dispatch
			d.mu.Lock()
			defer d.mu.Unlock()
			return len(d.waiting)
		}
		first, left := startWait("192.0.2.1:111")
		_, right := startWait("192.0.2.2:222")
		synctest.Wait()
		a.Equal(2, waiting())
		first.Cancel()
		a.ErrorIs(<-left, context.Canceled)
		synctest.Wait()
		a.Equal(1, waiting())
		time.Sleep(10*time.Second - time.Nanosecond)
		synctest.Wait()
		a.Equal(1, waiting())
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		a.ErrorIs(<-right, udppath.ErrBrokerMatch)
		a.Equal(end, time.Now())
		a.Zero(waiting())
		a.Empty(p.peers.pending)
	})
}
