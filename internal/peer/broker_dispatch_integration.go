//go:build !kamune_v3_profile || kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/udppath"
)

// One dispatcher and admission pool per socket, independent of broker
// channel rotation. A manual transport probe cannot compete for Accept.
// This table carries only the frozen association and a single result.
type brokerDispatcher struct {
	waiting                 map[brokerWaitKey]*brokerWait
	pool                    *admission
	done                    chan struct{}
	mu                      sync.Mutex
	manual, managed, closed bool
}

type brokerWaitKey struct {
	order   *byte
	attempt invitation.Attempt
}

func (o brokerOrigin) waiter() brokerWaitKey {
	return brokerWaitKey{order: o.pair.order, attempt: o.attempt}
}

type brokerWait struct {
	routingSecret
	ready     chan struct{}
	err       error
	remote    netip.Addr
	stream    brokerStream
	match     association
	delivered bool
}

func (l V3BrokerListener) prepare(
	m V3BrokerMatch, peer netip.AddrPort,
) (*brokerWait, error) {
	if m.owner == nil || m.Attempt == (invitation.Attempt{}) {
		return nil, ErrAssociation
	}
	a, err := m.association(listener)
	if err != nil {
		return nil, err
	}
	return l.waiter(a, peer)
}

func (l V3BrokerListener) waiter(
	m association, peer netip.AddrPort,
) (*brokerWait, error) {
	d := l.dispatch
	if d == nil || l.listener == nil || m.origin.owner == nil ||
		!m.bound(listener) || !peer.Addr().Is4() || peer.Port() == 0 {
		return nil, ErrAssociation
	}
	key := m.origin.waiter()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, ErrShutdown
	}
	if d.manual || d.waiting[key] != nil {
		return nil, ErrAssociation
	}
	if len(d.waiting) >= maxBrokerSetups {
		return nil, ErrAdmission
	}
	if d.done == nil {
		d.done = make(chan struct{})
		d.pool = newAdmission(initialBudgets())
		d.waiting = make(map[brokerWaitKey]*brokerWait)
		go l.run()
	}
	w := &brokerWait{match: m, remote: peer.Addr(), ready: make(chan struct{})}
	d.waiting[key] = w
	return w, nil
}

// The owner must report a KCP construction failure to the same waiter
// after Accept transfers responsibility for this path. No verifier,
// storage or blocking I/O runs under the dispatcher lock.
func (l V3BrokerListener) run() {
	d := l.dispatch
	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.closed = true
		for _, w := range d.waiting {
			if !w.delivered {
				w.deliver(brokerStream{}, ErrShutdown)
			}
		}
		close(d.done)
	}()
	for {
		p, snapshot, err := l.listener.Accept()
		if errors.Is(err, udppath.ErrBrokerMatch) {
			// A rejected binding has signaled its own pending loss.
			continue
		}
		if err != nil {
			return
		}
		s, err := openBrokerKCP(p, snapshot)
		d.offer(snapshot.origin.waiter(), s, err)
	}
}

func (w *brokerWait) deliver(s brokerStream, err error) {
	w.stream, w.err, w.delivered = s, err, true
	close(w.ready)
}

func (d *brokerDispatcher) offer(
	key brokerWaitKey, s brokerStream, err error,
) {
	d.mu.Lock()
	w := d.waiting[key]
	if w != nil && !w.delivered {
		w.deliver(s, err)
		d.mu.Unlock()
		return
	}
	d.mu.Unlock()
	if s.wire.Conn != nil {
		_ = s.wire.Close()
	}
}

// Settle cancellation, a failed kick and simultaneous delivery under
// the same lock. The loser disposes of an unclaimed stream exactly once.
func (d *brokerDispatcher) take(
	w *brokerWait, cause error,
) (brokerStream, error) {
	d.mu.Lock()
	if d.waiting[w.match.origin.waiter()] != w {
		d.mu.Unlock()
		return brokerStream{}, ErrAssociation
	}
	delete(d.waiting, w.match.origin.waiter())
	s, err := w.stream, w.err
	w.stream = brokerStream{}
	d.mu.Unlock()
	if cause != nil {
		err = cause
	}
	if err == nil {
		// The actual source port can differ. The immutable association
		// must still agree in full. Never resolve by the current IP.
		v := V3BrokerStream{stream: &s}
		if s.wire.Conn == nil || s.path.remote.Addr() != w.remote ||
			s.path.remote.Port() == 0 || !v.captured(w.match, s.path.remote) {
			err = ErrAssociation
		}
	}
	if err != nil {
		if s.wire.Conn != nil {
			_ = s.wire.Close()
		}
		return brokerStream{}, err
	}
	return s, nil
}

// At the original cutoff retire the exact slot. If insertion won,
// this ends INIT retries only. A pending path can still deliver DATA.
// Its own removal wakes the waiter without affecting another order.
func waitForPath(
	ctx context.Context, w *brokerWait, slot udppath.BrokerSlot, end time.Time,
) error {
	lost := slot.LostBeforeAccept()
	if lost == nil || end.IsZero() {
		return ErrAssociation
	}
	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			slot.Retire()
		case <-lost:
			return udppath.ErrBrokerMatch
		case <-w.ready:
			return peerpin.CheckContext(ctx)
		}
	}
}
