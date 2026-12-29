package broker

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"time"
)

func (p packetConn) deadlines(t time.Time, read, write bool) error {
	e := p.endpoint
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	if write {
		// A change affects pending path writes and a path write already
		// in progress. Never change a broker writer's socket deadline.
		if e.pathWrite {
			if err := e.pc.SetWriteDeadline(t); err != nil {
				return err
			}
		}
		e.writeDL = t
		e.writeWait.notify()
	}
	if read {
		e.readDL = t
		e.path.notify()
	}
	return nil
}

func (p packetConn) SetDeadline(t time.Time) error {
	return p.deadlines(t, true, true)
}

func (p packetConn) SetReadDeadline(t time.Time) error {
	return p.deadlines(t, true, false)
}

func (p packetConn) SetWriteDeadline(t time.Time) error {
	return p.deadlines(t, false, true)
}

func (e *socketEndpoint) acquire(
	ctx context.Context, path bool, until time.Time,
) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for {
		if e.closed {
			return net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path {
			until = e.writeDL
		}
		if deadlineExpired(until) {
			return os.ErrDeadlineExceeded
		}
		if !e.writing {
			// Always install this owner's deadline, including zero.
			if err := e.pc.SetWriteDeadline(until); err != nil {
				return err
			}
			e.writing, e.pathWrite = true, path
			return nil
		}
		wake := e.writeWait.listen()
		e.mu.Unlock()
		wait(ctx, wake, until)
		e.mu.Lock()
	}
}

func (e *socketEndpoint) release() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.writing, e.pathWrite = false, false
	e.writeWait.notify()
}

func (e *socketEndpoint) write(raw []byte, to net.Addr) (int, error) {
	n, err := e.pc.WriteTo(raw, to)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (p packetConn) WriteTo(raw []byte, to net.Addr) (int, error) {
	e := p.endpoint
	if err := e.acquire(context.Background(), true, time.Time{}); err != nil {
		return 0, err
	}
	defer e.release()
	return e.write(raw, to)
}

// One whole datagram, including the wait for the shared writer. The
// owner must independently check its flight, retry and traffic budgets.
func (e *socketEndpoint) writeBroker(
	ctx context.Context, until time.Time, raw []byte,
) error {
	p, err := parse(raw)
	if err != nil {
		return err
	}
	switch p.kind {
	case kindProbe, kindClient, kindConfirm, kindRecord:
	default:
		return errFlight
	}
	w, err := e.reserveBroker(ctx, until)
	if err != nil {
		return err
	}
	defer w.release()
	return w.send(raw)
}

// Reserve one exclusive writer before choosing an operation. No
// channel lock is held while waiting. Always release after send or
// cancellation, including when a recheck suppresses the packet.
type brokerWriter struct {
	ctx          context.Context
	endpoint     *socketEndpoint
	until        time.Time
	sealed, sent bool
}

func (e *socketEndpoint) reserveBroker(
	ctx context.Context, until time.Time,
) (*brokerWriter, error) {
	capAt := time.Now().Add(time.Second)
	if until.IsZero() || until.After(capAt) {
		until = capAt
	}
	if dl, ok := ctx.Deadline(); ok && dl.Before(until) {
		until = dl
	}
	if err := e.acquire(ctx, false, until); err != nil {
		return nil, err
	}
	return &brokerWriter{ctx: ctx, endpoint: e, until: until}, nil
}

func (w *brokerWriter) release() {
	w.endpoint.release()
	w.endpoint = nil
}

func (w *brokerWriter) check(at time.Time) error {
	if w.endpoint == nil {
		return errClosed
	}
	select {
	case <-w.endpoint.stop:
		return net.ErrClosed
	default:
	}
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if !at.Before(w.until) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (w *brokerWriter) send(raw []byte) error {
	if w.endpoint == nil {
		return errClosed
	}
	return w.writeTo(raw, w.endpoint.route.remote)
}

// The tagged listener also uses this one-shot reservation for its
// validated kick. It never changes an unrelated path's deadline.
func (w *brokerWriter) writeTo(raw []byte, to netip.AddrPort) error {
	e, ctx := w.endpoint, w.ctx
	if e == nil || w.sent {
		return errClosed
	}
	w.sent = true
	// Keep exclusive ownership through callback completion, so a late
	// cancellation cannot expire the next writer. The bounded socket
	// deadline still applies if cancellation cannot move it forward.
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = e.pc.SetWriteDeadline(time.Now())
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()
	if err := w.check(time.Now()); err != nil {
		return err
	}
	_, err := e.write(raw, net.UDPAddrFromAddrPort(to))
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
