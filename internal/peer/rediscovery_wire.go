package peer

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
)

var ErrDiscoveryDeadline = errors.New("peer discovery expired")

// The service adapter owns setup until this point. Capture the real
// event time even when the driver was queued. A shared listener uses
// its admission clock independently of any search.
func (x *setup) firstFrame(
	from firstFrameOrigin, received time.Time,
) (time.Time, error) {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if err := x.live(); err != nil {
		return time.Time{}, err
	}
	p := x.paired.reconnect
	now := time.Now()
	if l := p.shared; l != nil {
		want := relayForward
		if l.choice.service == viaBroker {
			want = brokerTransport
		}
		if from != want || received.IsZero() || received.After(now) {
			return time.Time{}, ErrRouting
		}
		return time.Time{}, nil
	}
	end, d := p.search.clock.arm(p.ticket, from, received, now)
	if d.action == retryCancelAttempt {
		return time.Time{}, ErrDiscoveryDeadline
	}
	if end.IsZero() {
		return time.Time{}, ErrRouting
	}
	return end, nil
}

// Serialized with both discovery timers by the owner book. On the
// listener this is also inside the admission transition.
func (p *reconnectSetup) handoff(now time.Time) error {
	q := p.search
	if err := q.signalsAt(now); err != nil {
		return err
	}
	if !q.selection.enabled(q.clock.side) {
		return ErrRouting
	}
	ok, d := q.clock.validated(p.ticket, now)
	if ok {
		return nil
	}
	if d.action == retryCancelAttempt || q.clock.stage == stoppingAttempt {
		return ErrDiscoveryDeadline
	}
	return ErrRouting
}

// A message leg need not support stream deadlines. Its exact Close
// still interrupts the pending write or read. Never set a deadline
// on a broker's UDP socket or a shared path.
func peerDeadline(w carrier, end time.Time) error {
	if stream, ok := w.(interface{ SetDeadline(time.Time) error }); ok {
		return stream.SetDeadline(end)
	}
	return nil
}

// Start the exact-leg watchdog before any pin read. Its callback can
// wake the connection while the book is held by a store operation.
// The driver joins the callback before reporting the attempt. Stop
// the timer under the book before sampling the handoff instant.
func (x *setup) dialHello(
	parent context.Context, w *reconnectLeg, pol policy, cutoff time.Time,
) (*verified, error) {
	p := x.paired.reconnect
	book := x.owner.book
	done := make(chan struct{})
	timer := time.AfterFunc(time.Until(cutoff), func() {
		defer close(done)
		w.expired.Store(true)
		_ = w.Close()
		book.mu.Lock()
		p.search.clock.alarm(p.ticket, time.Now())
		book.mu.Unlock()
	})
	stopped := false
	defer func() {
		if !stopped && !timer.Stop() {
			<-done
		}
	}()

	end := x.paired.end
	limit := cutoff
	if end.Before(limit) {
		limit = end
	}
	if err := w.SetDeadline(limit); err != nil {
		return nil, err
	}
	// Never parent the rest of the handshake to a discovery clock.
	ctx, cancel := context.WithDeadline(parent, limit)
	a, first, err := pol.start(ctx)
	cancel()
	if err != nil {
		if err == context.DeadlineExceeded && //nolint:errorlint // Unmixed only.
			!time.Now().Before(cutoff) {
			return nil, ErrDiscoveryDeadline
		}
		return nil, err
	}
	defer a.discard()
	a.ctx = parent
	if err := peerpin.CheckContext(parent); err != nil {
		return nil, err
	}
	now := time.Now()
	if !now.Before(end) {
		return nil, context.DeadlineExceeded
	}
	if !now.Before(cutoff) {
		return nil, ErrDiscoveryDeadline
	}
	v, err := responderFrames(a, w, first, func() error {
		book.mu.Lock()
		stopped = timer.Stop()
		now := time.Now()
		if !now.Before(end) {
			book.mu.Unlock()
			return context.DeadlineExceeded
		}
		err := p.handoff(now)
		book.mu.Unlock()
		if err != nil {
			return err
		}
		return w.SetDeadline(end)
	})
	if failure, ok := errors.AsType[*legError](err); ok && !stopped &&
		!failure.at.Before(cutoff) {
		var e net.Error
		if failure.expired || errors.As(err, &e) && e.Timeout() {
			return nil, ErrDiscoveryDeadline
		}
	}
	return v, err
}
