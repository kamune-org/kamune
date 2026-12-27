package broker

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

// A real in-memory PacketConn with a controllable blocked write.
// Every change to the active deadline wakes the blocked writer.
type blockedV3 struct {
	net.PacketConn
	allow       chan struct{}
	closed      chan struct{}
	wake        chan struct{}
	fence       chan struct{}
	mu          sync.Mutex
	deadline    time.Time
	calls       int
	fail, short bool
}

func (p *blockedV3) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	if p.fail {
		p.mu.Unlock()
		return io.ErrClosedPipe
	}
	p.deadline = t
	close(p.wake)
	p.wake = make(chan struct{})
	fence := p.fence
	p.mu.Unlock()
	if fence != nil && !t.IsZero() && !t.After(time.Now()) {
		<-fence
	}
	return nil
}

func (p *blockedV3) WriteTo(b []byte, to net.Addr) (int, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	for {
		p.mu.Lock()
		dl, wake := p.deadline, p.wake
		p.mu.Unlock()
		if !dl.IsZero() && !time.Now().Before(dl) {
			return 0, os.ErrDeadlineExceeded
		}
		var timer <-chan time.Time
		if !dl.IsZero() {
			timer = time.After(time.Until(dl))
		}
		select {
		case <-p.closed:
			return 0, net.ErrClosed
		case <-timer:
		case <-wake:
		case <-p.allow:
			if p.short {
				return len(b) - 1, nil
			}
			return p.PacketConn.WriteTo(b, to)
		}
	}
}

func (p *blockedV3) Close() error {
	close(p.closed)
	return p.PacketConn.Close()
}

func writerV3(t testing.TB) (*v3Endpoint, *blockedV3, []byte) {
	t.Helper()
	n := udptest.New()
	p := &blockedV3{PacketConn: socketV3(t, n, clientAddrV3), allow: make(chan struct{}, 1), closed: make(chan struct{}), wake: make(chan struct{})}
	e, err := openEndpointV3(p, serverAddrV3, pauseV3)
	require.New(t).NoError(err)
	_, _, h, _, _ := wireV3(t)
	return e, p, h.p[:]
}

func pathWriteV3(e *v3Endpoint) <-chan error {
	result := make(chan error, 1)
	go func() {
		_, err := e.PacketConn().WriteTo([]byte{1}, net.UDPAddrFromAddrPort(otherAddrV3))
		result <- err
	}()
	synctest.Wait()
	return result
}

func brokerWriteV3(ctx context.Context, e *v3Endpoint, probe []byte) <-chan error {
	result := make(chan error, 1)
	go func() {
		result <- e.writeBroker(ctx, time.Time{}, probe)
	}()
	synctest.Wait()
	return result
}

func TestV3EndpointWriterOwnership(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		e, p, probe := writerV3(t)
		defer e.Close()
		pc := e.PacketConn()
		path := pathWriteV3(e)
		a.Equal(1, p.calls)
		start := time.Now()
		// Broker cap includes waiting behind an indefinite path write.
		a.ErrorIs(e.writeBroker(t.Context(), start.Add(time.Hour), probe), os.ErrDeadlineExceeded)
		a.Equal(time.Second, time.Since(start))
		a.ErrorIs(e.writeBroker(t.Context(), time.Now().Add(time.Millisecond), probe), os.ErrDeadlineExceeded)
		a.Equal(1001*time.Millisecond, time.Since(start))
		a.True(p.deadline.IsZero())
		ctx, cancel := context.WithCancel(t.Context())
		broker := brokerWriteV3(ctx, e, probe)
		cancel()
		a.ErrorIs(<-broker, context.Canceled)
		a.Empty(path)
		broker = brokerWriteV3(t.Context(), e, probe)
		time.Sleep(200 * time.Millisecond)
		a.NoError(pc.SetWriteDeadline(time.Now()))
		a.ErrorIs(<-path, os.ErrDeadlineExceeded)
		synctest.Wait()
		a.Equal(2, p.calls)
		a.Equal(800*time.Millisecond, time.Until(p.deadline))
		a.ErrorIs(<-pathWriteV3(e), os.ErrDeadlineExceeded)
		a.NoError(pc.SetWriteDeadline(time.Time{}))
		path = pathWriteV3(e)
		a.NoError(pc.SetDeadline(time.Now().Add(10 * time.Millisecond)))
		a.ErrorIs(<-path, os.ErrDeadlineExceeded)
		a.Equal(790*time.Millisecond, time.Until(p.deadline))
		p.allow <- struct{}{}
		a.NoError(<-broker)
		a.NoError(pc.SetDeadline(time.Time{}))
		path = pathWriteV3(e)
		a.True(p.deadline.IsZero())
		a.NoError(pc.SetWriteDeadline(time.Now().Add(time.Second)))
		time.Sleep(time.Second - 1)
		a.NoError(pc.SetWriteDeadline(time.Time{}))
		time.Sleep(time.Hour)
		a.Empty(path)
		p.allow <- struct{}{}
		a.NoError(<-path)
	})
}

func TestV3EndpointWriterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		e, p, probe := writerV3(t)
		defer e.Close()
		ctx, cancel := context.WithCancel(t.Context())
		broker := brokerWriteV3(ctx, e, probe)
		p.fence = make(chan struct{})
		cancel()
		synctest.Wait()
		// The write returned, but cancellation is still in the socket.
		path := pathWriteV3(e)
		a.Equal(1, p.calls)
		a.Empty(broker)
		a.Empty(path)
		close(p.fence)
		a.ErrorIs(<-broker, context.Canceled)
		synctest.Wait()
		a.Equal(2, p.calls)
		a.True(p.deadline.IsZero())
		p.allow <- struct{}{}
		a.NoError(<-path)
		synctest.Wait()
		p.fail = true
		a.ErrorIs(<-pathWriteV3(e), io.ErrClosedPipe)
		a.ErrorIs(<-brokerWriteV3(t.Context(), e, probe), io.ErrClosedPipe)
		a.Equal(2, p.calls)
		p.fail = false
		p.short = true
		p.allow <- struct{}{}
		a.ErrorIs(<-brokerWriteV3(t.Context(), e, probe), io.ErrShortWrite)
		a.Equal(3, p.calls)
		a.ErrorIs(e.writeBroker(t.Context(), time.Time{}, nil), errV3Wire)
		_, _, h, _, _ := wireV3(t)
		a.ErrorIs(e.writeBroker(t.Context(), time.Time{}, h.b[:]), errV3Flight)
		a.Equal(3, p.calls)
	})
}

func TestV3EndpointCloseWriters(t *testing.T) {
	for _, brokerFirst := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			a := require.New(t)
			e, p, probe := writerV3(t)
			var path, broker <-chan error
			if brokerFirst {
				broker = brokerWriteV3(t.Context(), e, probe)
				path = pathWriteV3(e)
			} else {
				path = pathWriteV3(e)
				broker = brokerWriteV3(t.Context(), e, probe)
			}
			a.Equal(1, p.calls)
			var group sync.WaitGroup
			for range 16 {
				group.Go(func() { _ = e.PacketConn().Close() })
			}
			group.Wait()
			a.ErrorIs(<-path, net.ErrClosed)
			a.ErrorIs(<-broker, net.ErrClosed)
			a.ErrorIs(<-pathWriteV3(e), net.ErrClosed)
			a.ErrorIs(<-brokerWriteV3(t.Context(), e, probe), net.ErrClosed)
			a.Equal(1, p.calls)
		})
	}
}

type refuseResetV3 struct{ net.PacketConn }

var errResetV3 = errors.New("deadline reset failed")

func (refuseResetV3) SetDeadline(time.Time) error { return errResetV3 }

func TestV3EndpointTransfer(t *testing.T) {
	a := require.New(t)
	network := udptest.New()
	pc := socketV3(t, network, clientAddrV3)
	defer pc.Close()
	_, err := openEndpointV3(refuseResetV3{pc}, serverAddrV3, pauseV3)
	a.ErrorIs(err, errResetV3)
	a.NoError(pc.SetDeadline(time.Time{}))
	_, err = newEndpointV3(nil, serverAddrV3)
	a.ErrorIs(err, errV3Source)
}
