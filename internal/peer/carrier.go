package peer

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

var ErrIdle = errors.New("peer read timed out before the first byte")

// A carrier preserves frame boundaries and allows one reader and one
// writer concurrently. Close must interrupt both. Only return ErrIdle
// when the read consumed nothing, including any carrier framing. Relay
// Messages carry one unprefixed frame and need their own adapter.
type carrier interface {
	readFrame(accept func(int) bool) ([]byte, error)
	writeFrame([]byte) (int, error)
	io.Closer
}

// Raw direct TCP or KCP stream. Retain actual byte counts, including on
// failure. A wrapper that retries short writes cannot make this promise.
type stream struct{ net.Conn }

func (s stream) readFrame(accept func(int) bool) ([]byte, error) {
	var prefix [2]byte
	n, err := io.ReadFull(s.Conn, prefix[:])
	if err != nil {
		var timeout net.Error
		if n == 0 && errors.As(err, &timeout) && timeout.Timeout() {
			return nil, errors.Join(ErrIdle, err)
		}
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(prefix[:]))
	if size == 0 || !accept(size) {
		return nil, ErrFrame
	}
	frame := make([]byte, size)
	if _, err := io.ReadFull(s.Conn, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func (s stream) writeFrame(frame []byte) (int, error) {
	if len(frame) == 0 || len(frame) > 65535 {
		return 0, ErrFrame
	}
	buf := make([]byte, 2+len(frame))
	binary.BigEndian.PutUint16(buf, uint16(len(frame)))
	copy(buf[2:], frame)
	n, err := s.Write(buf)
	if err != nil {
		return 0, err
	}
	if n != len(buf) {
		return 0, io.ErrShortWrite
	}
	return len(frame), nil
}
