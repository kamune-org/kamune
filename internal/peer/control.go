package peer

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"time"
)

var ErrProbePending = errors.New("peer ping already pending")

// Bound each connection to one local challenge. A separate receive
// driver must keep processing records while the caller waits.
type challenge struct {
	ctx   context.Context
	ack   chan struct{}
	value [8]byte
}

func (p *challenge) expired() error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := p.ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (r records) checkAlive(ctx context.Context) error {
	if _, ok := ctx.Deadline(); !ok {
		return ErrState
	}
	p := &challenge{ctx: ctx, ack: make(chan struct{})}
	if _, err := io.ReadFull(rand.Reader, p.value[:]); err != nil {
		return err
	}
	msg := outbound{route: ping, data: p.value[:], probe: p}
	if err := r.write(msg); err != nil {
		return err
	}
	defer func() {
		r.mu.Lock()
		if r.probe == p {
			r.probe = nil
		}
		r.mu.Unlock()
	}()
	select {
	case <-p.ack:
		return nil
	case <-r.done:
		return ErrRetired
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Called under mu only after normal authentication and accounting.
func (r records) acceptPong(echo [8]byte) {
	p := r.probe
	if p == nil || p.value != echo || p.expired() != nil {
		return
	}
	r.probe = nil
	close(p.ack)
}

// A bounded reply queue keeps the reader free for a simultaneous Pong
// on an unbuffered stream. The serial writer rechecks liveness before
// consuming a sequence, even if retirement raced the enqueue.
func (r records) answerPings() {
	for {
		select {
		case <-r.done:
			return
		case echo := <-r.pongs:
			if err := r.send(pong, echo[:]); err != nil {
				r.interrupt()
				return
			}
		}
	}
}
