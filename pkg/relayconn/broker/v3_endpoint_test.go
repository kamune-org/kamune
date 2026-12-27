package broker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func socketV3(t testing.TB, network *udptest.Net, addr netip.AddrPort) net.PacketConn {
	t.Helper()
	pc, err := network.Listen(addr.String())
	require.New(t).NoError(err)
	return pc
}

func memoryEndpointV3(t testing.TB, network *udptest.Net, addr netip.AddrPort) *v3Endpoint {
	t.Helper()
	pc := socketV3(t, network, addr)
	e, err := openEndpointV3(pc, serverAddrV3, pauseV3)
	require.New(t).NoError(err)
	return e
}

func receivedV3(t testing.TB, pc net.PacketConn, src netip.AddrPort, want []byte) {
	t.Helper()
	a := require.New(t)
	var buf [1600]byte
	n, from, err := pc.ReadFrom(buf[:])
	a.NoError(err)
	a.Equal(net.UDPAddrFromAddrPort(src), from)
	a.Equal(len(want), n)
	a.True(bytes.Equal(want, buf[:n]))
}

func TestV3EndpointDemux(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		network := udptest.New()
		e := memoryEndpointV3(t, network, clientAddrV3)
		defer e.Close()
		pc := e.PacketConn()
		_, _, h, c, s := wireV3(t)
		for _, v := range []byte{0, 1, 2, 4, 255} {
			bad := bytes.Clone(h.b[:])
			bad[4] = v
			network.Inject(serverAddrV3, clientAddrV3, bad)
		}
		for _, raw := range [][]byte{[]byte("KBRK"), h.b[:59], h.p[:], c[0], append(bytes.Clone(s[0]), 0), bytes.Repeat([]byte("KBRK"), 16383)} {
			network.Inject(serverAddrV3, clientAddrV3, raw)
		}
		for _, addr := range []netip.AddrPort{otherAddrV3, netip.MustParseAddrPort("198.51.100.1:3002")} {
			network.Inject(addr, clientAddrV3, h.b[:])
		}
		for _, n := range []int{1501, 65507} {
			network.Inject(otherAddrV3, clientAddrV3, make([]byte, n))
		}
		good := [][]byte{nil, {0}, {1}, {15}, {16}, []byte("K"), []byte("KB"), []byte("KBR"), []byte("KBRX"), bytes.Repeat([]byte{5}, 1500)}
		for _, raw := range good {
			network.Inject(otherAddrV3, clientAddrV3, raw)
		}
		network.Inject(serverAddrV3, clientAddrV3, h.b[:])
		network.Inject(serverAddrV3, clientAddrV3, []byte{42})
		network.Inject(serverAddrV3, clientAddrV3, s[0])
		synctest.Wait()
		a.Equal(v3SocketStats{oversize: 2, invalidBroker: 13}, e.stats())
		for _, raw := range good {
			receivedV3(t, pc, otherAddrV3, raw)
		}
		receivedV3(t, pc, serverAddrV3, []byte{42})
		for _, raw := range [][]byte{h.b[:], s[0]} {
			got, err := e.readBroker(t.Context())
			a.NoError(err)
			a.Equal(raw, got.data)
			a.Equal(serverAddrV3, got.from)
		}
		a.Zero(e.path.count)
		a.Zero(e.broker.count)
		pc.LocalAddr().(*net.UDPAddr).IP[0] = 0
		a.Equal(net.UDPAddrFromAddrPort(clientAddrV3), pc.LocalAddr())
	})
}

func TestV3EndpointQueues(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		e := memoryEndpointV3(t, n, clientAddrV3)
		defer e.Close()
		pc := e.PacketConn()
		record := make([]byte, 1232)
		putHeaderV3(record, v3Record, v3ID{1})
		record[29] = 1
		path := make([]byte, 1500)
		for i := range 257 {
			path[0] = byte(i)
			record[30] = byte(i)
			n.Inject(otherAddrV3, clientAddrV3, path)
			n.Inject(serverAddrV3, clientAddrV3, record)
			if i%32 == 31 {
				synctest.Wait()
			}
		}
		synctest.Wait()
		a.Equal(v3SocketStats{pathDrops: 1, brokerDrops: 1}, e.stats())
		a.Equal(256, e.path.count)
		a.Equal(256, e.broker.count)
		size := 0
		for i := range 256 {
			size += cap(e.path.items[i].data) + cap(e.broker.items[i].data)
		}
		a.Equal(699392, size)
		for i := range 256 {
			d, err := e.readBroker(t.Context())
			a.NoError(err)
			a.Equal(byte(i), d.data[30])
		}
		n.Inject(serverAddrV3, clientAddrV3, record)
		synctest.Wait()
		a.Equal(1, e.broker.count)
		for i := range 256 {
			var buf [1]byte
			count, addr, err := pc.ReadFrom(buf[:])
			a.NoError(err)
			a.Equal(1, count)
			a.Equal(byte(i), buf[0])
			a.Equal(net.UDPAddrFromAddrPort(otherAddrV3), addr)
		}
		n.Inject(otherAddrV3, clientAddrV3, path)
		synctest.Wait()
		a.NoError(pc.Close())
		a.Zero(e.broker.items)
		a.Zero(e.path.items)
		_, err := e.readBroker(t.Context())
		a.ErrorIs(err, net.ErrClosed)
		_, _, err = pc.ReadFrom(path)
		a.ErrorIs(err, net.ErrClosed)
		a.ErrorIs(pc.SetDeadline(time.Time{}), net.ErrClosed)
	})
}

func TestV3EndpointReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		pc := socketV3(t, n, clientAddrV3)
		a.NoError(pc.SetDeadline(time.Now().Add(-time.Second)))
		e, err := openEndpointV3(pc, serverAddrV3, pauseV3)
		a.NoError(err)
		defer e.Close()
		path := e.PacketConn()
		read := func() <-chan error {
			done := make(chan error, 1)
			go func() {
				_, _, err := path.ReadFrom(make([]byte, 5))
				done <- err
			}()
			synctest.Wait()
			return done
		}
		r := read()
		a.NoError(path.SetReadDeadline(time.Now().Add(time.Second)))
		time.Sleep(time.Second - 1)
		a.NoError(path.SetReadDeadline(time.Time{}))
		time.Sleep(time.Hour)
		a.Empty(r)
		a.NoError(path.SetReadDeadline(time.Now()))
		a.ErrorIs(<-r, os.ErrDeadlineExceeded)
		_, _, h, _, _ := wireV3(t)
		n.Inject(otherAddrV3, clientAddrV3, []byte{5})
		n.Inject(serverAddrV3, clientAddrV3, h.b[:])
		d, err := e.readBroker(t.Context())
		a.NoError(err)
		a.Equal(h.b[:], d.data)
		a.ErrorIs(<-read(), os.ErrDeadlineExceeded)
		a.NoError(path.SetDeadline(time.Time{}))
		receivedV3(t, path, otherAddrV3, []byte{5})
		a.NoError(path.SetReadDeadline(time.Now().Add(time.Second)))
		a.ErrorIs(<-read(), os.ErrDeadlineExceeded)
		a.NoError(path.SetReadDeadline(time.Time{}))
		r = read()
		cancelled := make(chan error, 1)
		ctx, cancel := context.WithCancel(t.Context())
		go func() { _, err := e.readBroker(ctx); cancelled <- err }()
		synctest.Wait()
		cancel()
		a.ErrorIs(<-cancelled, context.Canceled)
		a.Empty(r)
		go func() { _, err := e.readBroker(t.Context()); cancelled <- err }()
		synctest.Wait()
		a.NoError(pc.Close())
		a.ErrorIs(<-r, net.ErrClosed)
		a.ErrorIs(<-cancelled, net.ErrClosed)
		<-e.done
	})
}

type errorsV3 struct {
	net.PacketConn
	calls   atomic.Int64
	bufSize atomic.Int64
}

func (p *errorsV3) ReadFrom(b []byte) (int, net.Addr, error) {
	p.bufSize.Store(int64(len(b)))
	i := p.calls.Add(1)
	switch {
	case i == 101 || i > 165:
		return p.PacketConn.ReadFrom(b)
	case i%4 == 0:
		return 0, nil, syscall.Errno(10040)
	case i%4 == 1:
		return 0, nil, io.ErrShortBuffer
	case i%4 == 2:
		return 0, nil, os.ErrDeadlineExceeded
	default:
		return 0, nil, errors.New("transient")
	}
}

func TestV3EndpointReadErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		pc := &errorsV3{PacketConn: socketV3(t, n, clientAddrV3)}
		var waits []time.Duration
		pause := func(stop <-chan struct{}, d time.Duration) bool {
			waits = append(waits, d)
			return pauseV3(stop, d)
		}
		e, err := openEndpointV3(pc, serverAddrV3, pause)
		a.NoError(err)
		defer e.Close()
		for i := range 2 {
			n.Inject(otherAddrV3, clientAddrV3, []byte{byte(i)})
		}
		for i := range 2 {
			receivedV3(t, e.PacketConn(), otherAddrV3, []byte{byte(i)})
		}
		synctest.Wait()
		a.EqualValues(65536, pc.bufSize.Load())
		a.EqualValues(164, e.stats().readErrors)
		a.Len(waits, 38)
		for i, d := range waits[:37] {
			a.Equal(min(time.Second, (5*time.Millisecond)<<i), d)
		}
		a.Equal(5*time.Millisecond, waits[37])
		a.Zero(e.stats().pathDrops)
		a.NoError(e.Close())
		pc = &errorsV3{PacketConn: socketV3(t, n, clientAddrV3)}
		e, err = openEndpointV3(pc, serverAddrV3, pauseV3)
		a.NoError(err)
		synctest.Wait()
		a.EqualValues(64, pc.calls.Load())
		before := time.Now()
		a.NoError(e.Close())
		a.Equal(before, time.Now())
	})
}

func BenchmarkV3EndpointQueue(b *testing.B) {
	for _, size := range []int{0, 86, 1232, 1500} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			raw := make([]byte, size)
			var q v3Queue
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				q.push(clientAddrV3, raw)
				q.pop()
			}
		})
	}
}
