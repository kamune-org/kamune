package peer

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Admission, the watchdog, cancellation and final cleanup can all
// interrupt one attempt. Join the exact Close without touching a
// registration, an unrelated connection or a shared UDP socket.
type reconnectLeg struct {
	carrier
	err         error
	once        sync.Once
	expired     atomic.Bool
	transferred atomic.Bool
}

func (w *reconnectLeg) Close() error {
	w.once.Do(func() { w.err = w.carrier.Close() })
	return w.err
}

func (w *reconnectLeg) SetDeadline(end time.Time) error {
	return w.observe(peerDeadline(w.carrier, end))
}

func (w *reconnectLeg) SetWriteDeadline(end time.Time) error {
	if s, ok := w.carrier.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return s.SetWriteDeadline(end)
	}
	return ErrState
}

// Tag only carrier failures. The verifier or store can independently
// return EOF or a timeout. Freeze the observation before waiting on
// the book or on any timer callback or teardown.
type legError struct {
	error
	at      time.Time
	expired bool
}

func (e *legError) Unwrap() error { return e.error }

func (w *reconnectLeg) observe(err error) error {
	if err == nil || w.transferred.Load() {
		return err
	}
	at, expired := time.Now(), w.expired.Load()
	if !transportError(err) {
		return err
	}
	return &legError{error: err, at: at, expired: expired}
}

func (w *reconnectLeg) readFrame(accept func(int) bool) ([]byte, error) {
	frame, err := w.carrier.readFrame(accept)
	return frame, w.observe(err)
}

func (w *reconnectLeg) writeFrame(raw []byte) (int, error) {
	n, err := w.carrier.writeFrame(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	return n, w.observe(err)
}

// KCP wraps its timeout and closed-pipe errors with a stack. Accept
// single-cause wrappers, never a mixed error. The sole permitted join
// is stream.readFrame's ErrIdle plus one pure timeout.
//
//nolint:errorlint // Inspect each wrapper, rejecting mixed causes.
func transportError(err error) bool {
	network := false
	for err != nil {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			list := joined.Unwrap()
			return len(list) == 2 && list[0] == ErrIdle && timeoutOnly(list[1])
		}
		if _, ok := err.(*net.OpError); ok {
			network = true
		}
		if inner := errors.Unwrap(err); inner != nil {
			err = inner
			continue
		}
		switch err {
		case io.EOF, io.ErrUnexpectedEOF, io.ErrClosedPipe, io.ErrShortWrite,
			net.ErrClosed, ErrIdle:
			return true
		}
		if _, ok := err.(syscall.Errno); ok && network {
			return true
		}
		return timeoutOnly(err)
	}
	return false
}

func timeoutOnly(err error) bool {
	for err != nil {
		if _, joined := err.(interface{ Unwrap() []error }); joined {
			return false
		}
		inner := errors.Unwrap(err)
		if inner == nil {
			n, ok := errors.AsType[net.Error](err)
			return ok && n.Timeout()
		}
		err = inner
	}
	return false
}
