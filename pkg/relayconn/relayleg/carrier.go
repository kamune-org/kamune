package relayleg

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"

	"github.com/coder/websocket"
)

var errFraming = errors.New("invalid relay carrier frame")

// Bounds exclude TCP length bytes and WebSocket framing. The owner
// supplies a single exact length for hellos and a range for records.
type frameBounds struct{ min, max int }

func (b frameBounds) fits(n int) bool {
	return b.min > 0 && b.min <= n && n <= b.max && b.max <= math.MaxUint16
}

type frameCarrier interface {
	read(context.Context, frameBounds) ([]byte, error)
	write(context.Context, []byte) error
	abort()
}

// Both stream carriers use the same framing after transport setup.
// Canceling an in-flight frame makes the whole carrier unusable.
type streamCarrier struct{ conn net.Conn }

func (s streamCarrier) abort() { _ = s.conn.Close() }

func (s streamCarrier) read(
	ctx context.Context, bounds frameBounds,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, s.abort)
	defer stop()
	var prefix [2]byte
	if _, err := io.ReadFull(s.conn, prefix[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(prefix[:]))
	if !bounds.fits(n) {
		return nil, errFraming
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(s.conn, b); err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return b, nil
}

func (s streamCarrier) write(ctx context.Context, b []byte) error {
	if len(b) == 0 || len(b) > math.MaxUint16 {
		return errFraming
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, s.abort)
	defer stop()
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(b)))
	for _, part := range [][]byte{prefix[:], b} {
		n, err := s.conn.Write(part)
		if err != nil {
			return err
		}
		if n != len(part) {
			return io.ErrShortWrite
		}
	}
	if !stop() {
		return ctx.Err()
	}
	return nil
}

type socketCarrier struct{ conn *websocket.Conn }

func (w socketCarrier) abort() { _ = w.conn.CloseNow() }

func (w socketCarrier) read(
	ctx context.Context, bounds frameBounds,
) ([]byte, error) {
	if !bounds.fits(bounds.max) {
		return nil, errFraming
	}
	// Reader spans fragments of exactly one message. Allow a single
	// excess byte so a valid prefix of a larger message cannot pass.
	w.conn.SetReadLimit(int64(bounds.max))
	typ, r, err := w.conn.Reader(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary {
		return nil, errFraming
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(bounds.max)+1))
	if err != nil {
		return nil, err
	}
	if !bounds.fits(len(b)) {
		return nil, errFraming
	}
	return b, nil
}

func (w socketCarrier) write(ctx context.Context, b []byte) error {
	if len(b) == 0 || len(b) > math.MaxUint16 {
		return errFraming
	}
	return w.conn.Write(ctx, websocket.MessageBinary, b)
}
