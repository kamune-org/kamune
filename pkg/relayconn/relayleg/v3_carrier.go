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

var errV3Framing = errors.New("invalid relay carrier frame")

// Bounds exclude TCP length bytes and WebSocket framing. The owner
// supplies a single exact length for hellos and a range for records.
type v3Bounds struct{ min, max int }

func (b v3Bounds) fits(n int) bool {
	return b.min > 0 && b.min <= n && n <= b.max && b.max <= math.MaxUint16
}

type v3Carrier interface {
	read(context.Context, v3Bounds) ([]byte, error)
	write(context.Context, []byte) error
	abort()
}

// Both stream carriers use the same framing after transport setup.
// Canceling an in-flight frame makes the whole carrier unusable.
type v3Stream struct{ conn net.Conn }

func (s v3Stream) abort() { _ = s.conn.Close() }

func (s v3Stream) read(ctx context.Context, bounds v3Bounds) ([]byte, error) {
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
		return nil, errV3Framing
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

func (s v3Stream) write(ctx context.Context, b []byte) error {
	if len(b) == 0 || len(b) > math.MaxUint16 {
		return errV3Framing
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

type v3Socket struct{ conn *websocket.Conn }

func (w v3Socket) abort() { _ = w.conn.CloseNow() }

func (w v3Socket) read(ctx context.Context, bounds v3Bounds) ([]byte, error) {
	if !bounds.fits(bounds.max) {
		return nil, errV3Framing
	}
	// Reader spans fragments of exactly one message. Allow a single
	// excess byte so a valid prefix of a larger message cannot pass.
	w.conn.SetReadLimit(int64(bounds.max))
	typ, r, err := w.conn.Reader(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary {
		return nil, errV3Framing
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(bounds.max)+1))
	if err != nil {
		return nil, err
	}
	if !bounds.fits(len(b)) {
		return nil, errV3Framing
	}
	return b, nil
}

func (w v3Socket) write(ctx context.Context, b []byte) error {
	if len(b) == 0 || len(b) > math.MaxUint16 {
		return errV3Framing
	}
	return w.conn.Write(ctx, websocket.MessageBinary, b)
}
