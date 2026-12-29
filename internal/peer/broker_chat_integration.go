//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Check ownership before taking a published result from the broker.
// Bind repeats the decision on the consumed immutable match.
func (o V3TestPeerOrder) Check(
	attempt invitation.Attempt, side V3TestBrokerRole,
) error {
	q := o.q
	if q == nil || q.used.Load() || q.attempt != attempt ||
		attempt == (invitation.Attempt{}) || V3TestBrokerRole(q.x.side) != side {
		return ErrAssociation
	}
	return q.check(q.x.ctx, q.expected)
}

func (o V3TestPeerOrder) bind(
	m V3TestBrokerMatch, side role,
) (V3TestBrokerMatch, error) {
	var zero V3TestBrokerMatch
	if err := o.Check(m.Attempt, V3TestBrokerRole(side)); err != nil {
		return zero, err
	}
	q := o.q
	if m.owner != nil || m.Role != V3TestBrokerRole(side) ||
		m.Inviter != q.inviter || m.HasInviter != (side == dialer) ||
		side == dialer && m.Expected != q.expected ||
		side == listener && m.Expected != (attest.PublicIdentity{}) {
		return zero, ErrAssociation
	}
	m.owner, m.Expected = q.peers.mark, q.expected
	a, err := m.association(side)
	if err != nil {
		return zero, err
	}
	if err := a.expected.preflight(q.x.owner.book.key.Identity()); err != nil {
		return zero, err
	}
	if !q.used.CompareAndSwap(false, true) {
		return zero, ErrAssociation
	}
	return m, nil
}

type V3TestBrokerChat struct {
	routingSecret
	r         records
	id        sessionID
	reading   *atomic.Bool
	directUDP bool
}

// Dial spends this order even if path setup fails. The broker callback
// owns only dispatch and handoff. Release all broker jobs and locks
// before entering the verifier or waiting for a peer response.
func (o V3TestPeerOrder) Dial(
	m V3TestBrokerMatch, target netip.AddrPort,
	open func(context.Context, V3TestBrokerMatch) (V3TestBrokerStream, error),
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	if open == nil || !target.Addr().Is4() || target.Port() == 0 {
		return zero, ErrAssociation
	}
	m, err := o.bind(m, dialer)
	if err != nil {
		return zero, err
	}
	q := o.q
	defer q.finish()
	s, err := open(q.x.ctx, m)
	if err != nil {
		_ = s.Close()
		return zero, err
	}
	if s.spent == nil || !s.spent.CompareAndSwap(false, true) {
		return zero, ErrAssociation
	}
	if !s.Captured(m, target) {
		if s.stream != nil {
			_ = s.stream.wire.Close()
		}
		return zero, ErrAssociation
	}
	return q.dial(*s.stream)
}

func (q *brokerPeerOrder) dial(s brokerStream) (V3TestBrokerChat, error) {
	x, w := q.x, s.wire
	end, _ := x.ctx.Deadline()
	closed := make(chan struct{})
	stop := context.AfterFunc(x.ctx, func() {
		_ = w.Close()
		close(closed)
	})
	r, err := q.handshake(s, end)
	if !stop() {
		<-closed
		err = errors.Join(err, x.ctx.Err())
	}
	if err == nil {
		err = w.SetDeadline(time.Time{})
	}
	if err == nil {
		err = peerpin.CheckContext(x.ctx)
	}
	if err != nil {
		if r.recordState != nil {
			r.interrupt()
		} else {
			_ = w.Close()
		}
		return V3TestBrokerChat{}, err
	}
	return V3TestBrokerChat{r: r.records, id: r.id, reading: new(atomic.Bool)}, nil
}

func (q *brokerPeerOrder) handshake(
	s brokerStream, end time.Time,
) (directResult, error) {
	pending, first, err := q.policy(s.path).start(q.x.ctx)
	if err != nil {
		return directResult{}, err
	}
	defer pending.discard()
	// No probe or marker precedes the RFC007 ClientHello.
	v, err := directResponder(pending, s.wire.Conn, first, s.start, end)
	if err != nil {
		return directResult{}, err
	}
	defer v.h.discard()
	return q.x.dialVerified(v, s.wire, q.x.checkOptions())
}

// Register the waiter before installation and the single NAT kick.
// No per-attempt goroutine calls the shared listener's Accept.
func (o V3TestPeerOrder) Accept(
	l V3TestBrokerListener, m V3TestBrokerMatch,
	peer netip.AddrPort, end time.Time,
	install func(context.Context, V3TestBrokerMatch) (udppath.BrokerSlot, error),
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	if install == nil || end.IsZero() || !time.Now().Before(end) {
		return zero, ErrAssociation
	}
	m, err := o.bind(m, listener)
	if err != nil {
		return zero, err
	}
	q := o.q
	defer q.finish()
	w, err := l.prepare(m, peer)
	if err != nil {
		return zero, err
	}
	ctx := q.x.ctx
	slot, err := install(ctx, m)
	if err == nil {
		err = waitForPath(ctx, w, slot, end)
	}
	slot.Retire()
	s, err := l.dispatch.take(w, err)
	if err != nil {
		return zero, err
	}
	return q.accept(l.dispatch.pool, s)
}

func (q *brokerPeerOrder) accept(
	pool *admission, s brokerStream,
) (V3TestBrokerChat, error) {
	x := q.x
	slot, err := pool.enter(x.ctx, incoming{
		wire: s.wire, start: s.start, policy: q.policy(s.path),
	})
	if err != nil {
		return V3TestBrokerChat{}, err
	}
	r, err := x.acceptPeer(slot, x.checkOptions())
	// Only a fully written terminal Confirm returns Busy or Stop.
	// A KCP write queues the frame. Immediate close can discard it.
	if r.outcome == busy || r.outcome == stop {
		s.linger(slot)
	}
	if err == nil {
		err = s.wire.SetDeadline(time.Time{})
	}
	err = errors.Join(err, slot.release(err == nil))
	if err == nil {
		err = peerpin.CheckContext(x.ctx)
	}
	if err != nil {
		if r.recordState != nil {
			r.interrupt()
		}
		return V3TestBrokerChat{}, err
	}
	return V3TestBrokerChat{r: r.records, id: r.id, reading: new(atomic.Bool)}, nil
}

func (s *brokerStream) linger(slot *slot) {
	if k, ok := s.wire.Conn.(*kcp.UDPSession); ok {
		slot.lingerRefusal(k.GetSRTT())
	}
}

// Retain the original bounded slot, with no owner or admission lock
// held during the wait. Never extend a deadline or assume delivery.
func (s *slot) lingerRefusal(srtt int32) {
	s.pool.mu.Lock()
	end := s.deadline
	live := s.liveLocked(finishing, time.Now()) == nil
	s.pool.mu.Unlock()
	if !live {
		return
	}
	if d, ok := s.ctx.Deadline(); ok && d.Before(end) {
		end = d
	}
	delay := min(time.Until(end), udppath.CloseLinger(srtt))
	if delay <= 0 {
		return
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-s.ctx.Done():
	}
}

// Compare the verified session without exporting its identifier.
func (c V3TestBrokerChat) SameSession(other V3TestBrokerChat) bool {
	return c.id.valid() && c.id == other.id
}

func (c V3TestBrokerChat) Send(data []byte) error {
	if c.r.recordState == nil {
		return ErrRetired
	}
	return c.r.send(chat, data)
}

// A chat-only reader must never consume a pairing action.
func (c V3TestBrokerChat) Receive() ([]byte, error) {
	if c.r.recordState != nil && c.r.pair != nil {
		return nil, ErrPairState
	}
	ev, err := c.Next()
	return ev.Data, err
}

func (c V3TestBrokerChat) Interrupt() {
	if c.r.recordState != nil {
		c.r.interrupt()
	}
}
