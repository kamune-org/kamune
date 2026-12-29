package peer

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// Capture start order before waiting for a TCP accept. Abandon the
// ticket if that wait fails. The listener itself remains independent
// of individual handshakes, attachments and peer revocation.
type directWait struct {
	setup   *setup
	pool    *admission
	options directOptions
	used    atomic.Bool
}

func (o *localOwner) waitDirect(
	ctx context.Context, pool *admission, p directOptions,
) (*directWait, error) {
	if pool == nil || p.verify == nil || p.prior != "" {
		return nil, ErrState
	}
	x, err := o.beginFor(ctx, listener, "", p.denyFallback, p.pins)
	if err != nil {
		return nil, err
	}
	return &directWait{setup: x, pool: pool, options: p}, nil
}

func (w *directWait) cancel() error {
	if !w.used.CompareAndSwap(false, true) {
		return ErrState
	}
	return w.setup.abandon()
}

// accepted is the instant of the TCP accept, including queue delay.
func (w *directWait) accept(
	conn *net.TCPConn, accepted time.Time,
) (result directResult, err error) {
	if !w.used.CompareAndSwap(false, true) {
		if conn != nil {
			_ = conn.Close()
		}
		return result, ErrState
	}
	x, p := w.setup, w.options
	if conn == nil {
		return result, errors.Join(ErrState, x.abandon())
	}
	if err := x.enter(); err != nil {
		return result, errors.Join(err, x.abandon(), conn.Close())
	}
	defer x.owner.drivers.Done()
	policy := p.policy(x)
	addr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		err = errors.Join(ErrState, x.abandon())
		_ = conn.Close()
		return result, err
	}
	policy.path.remote = addr.AddrPort()
	policy.path.returnRoutable = true
	s, err := w.pool.enter(x.ctx, incoming{
		wire: stream{conn}, start: accepted, policy: policy,
	})
	if err != nil {
		return result, errors.Join(err, x.abandon())
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, x.abandon(), s.release(false))
			return
		}
		err = s.release(true)
		x.cancel()
		if err != nil {
			result.interrupt()
			result = directResult{}
		}
	}()
	return x.acceptPeer(s, p)
}

// Admission has already bound the actual carrier and its policy. Never
// reconstruct an untrusted path from the direct connection options.
func (x *setup) acceptPeer(
	s *slot, p directOptions,
) (result directResult, err error) {
	v, err := s.accept()
	if err != nil {
		return result, err
	}
	defer v.h.discard()
	blocked, err := x.arm(v)
	if err != nil {
		return result, err
	}
	approved := !x.start.firstOnly && x.paired == nil &&
		p.approveFor(v, blocked) == nil
	// Even refusal or cancellation during the prompt cannot erase a
	// verified disagreement. Resolve it before any result or cleanup.
	res, err := x.compare(v, approved)
	if err != nil {
		return result, err
	}
	d, err := x.respond(v, res)
	if err != nil {
		return result, err
	}
	var id sessionID
	err = s.reply(v, d, func(fresh sessionID) error {
		id = fresh
		return x.reserve(v, id)
	})
	if err != nil {
		return result, err
	}
	if d.outcome == busy || d.outcome == stop {
		return refused(d)
	}
	r, err := v.activate(s.wire, x)
	if err != nil {
		return result, err
	}
	return directResult{records: r, id: id, outcome: d.outcome}, nil
}
