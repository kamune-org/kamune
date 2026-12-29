package peer

import (
	"context"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Only the service adapter supplies the path and the receipt time.
// This driver takes ownership of the exact connection on entry.
type reconnectPath struct {
	wire   carrier
	pool   *admission
	verify verifier
	linger func(*slot)
	at     time.Time
	route  path
	from   firstFrameOrigin
}

func (x *setup) claimReconnect() bool {
	if x == nil || x.paired == nil {
		return false
	}
	p := x.paired.reconnect
	return p != nil && p.driver == x && p.claimed.CompareAndSwap(false, true)
}

// The service failed before transferring a carrier. The adapter must
// first release any pending setup and registration. Share the one-shot
// claim with reconnectPeer, including when cancellation races handoff.
func (x *setup) failRoute(cause attemptResult) (retryDecision, error) {
	if !x.claimReconnect() {
		return retryDecision{}, ErrState
	}
	x.owner.book.mu.Lock()
	state := x.live()
	x.owner.book.mu.Unlock()
	if cause == searchCommitted {
		state = ErrState
	}
	err := errors.Join(state, x.abandon())
	p := x.paired.reconnect
	if err != nil {
		cause = searchTerminal
	}
	if p.shared != nil {
		p.cause = cause
		return retryDecision{}, err
	}
	d, final := p.search.reportFor(x, p.ticket, cause)
	return d, errors.Join(err, final)
}

func (x *setup) reconnectPeer(
	in reconnectPath,
) (directResult, retryDecision, error) {
	if in.wire == nil {
		d, err := x.failRoute(searchTerminal)
		return directResult{}, d, errors.Join(ErrState, err)
	}
	if !x.claimReconnect() {
		_ = in.wire.Close()
		return directResult{}, retryDecision{}, ErrState
	}
	w := &reconnectLeg{carrier: in.wire}
	if err := x.enter(); err != nil {
		return x.endPeer(w, nil, directResult{}, err)
	}
	defer x.owner.drivers.Done()
	defer x.watchPaired()()
	cutoff, err := x.firstFrame(in.from, in.at)
	if err != nil {
		return x.endPeer(w, nil, directResult{}, err)
	}
	policy, err := x.reconnectPolicy(in.route, in.verify)
	if err != nil {
		return x.endPeer(w, nil, directResult{}, err)
	}
	if x.side == dialer {
		result, err := x.reconnectDial(w, policy, cutoff)
		return x.endPeer(w, nil, result, err)
	}
	if in.pool == nil {
		return x.endPeer(w, nil, directResult{}, ErrState)
	}
	candidate := incoming{start: in.at, wire: w, policy: policy}
	p := x.paired.reconnect
	if p.shared != nil {
		candidate.shared = p.shared.route
	} else {
		candidate.prebound, candidate.cutoff = p, cutoff
	}
	s, err := in.pool.reserve(x.ctx, candidate)
	if err != nil {
		return x.endPeer(w, nil, directResult{}, err)
	}
	result, err := x.acceptPeer(s, directOptions{})
	if in.linger != nil && (result.outcome == stop || result.outcome == busy) {
		in.linger(s)
	}
	return x.endPeer(w, s, result, err)
}

func (x *setup) reconnectDial(
	w *reconnectLeg, policy policy, cutoff time.Time,
) (result directResult, err error) {
	closed := make(chan struct{})
	stop := context.AfterFunc(x.ctx, func() {
		_ = w.Close()
		close(closed)
	})
	defer func() {
		if !stop() {
			<-closed
		}
		if err == nil {
			err = peerpin.CheckContext(x.ctx)
		}
	}()
	v, err := x.dialHello(x.ctx, w, policy, cutoff)
	if err != nil {
		return directResult{}, err
	}
	defer v.h.discard()
	return x.dialVerified(v, w, directOptions{prior: sessionID(x.plan.Requested)})
}

// Freeze the cause before closing the connection. A lost Confirm
// cannot reverse a committed fallback. The authenticated generation
// comparison takes precedence even over an encrypted Busy.
//
//nolint:errorlint // Only exact driver results may authorize a retry.
func (x *setup) peerResult(s *slot, err error) attemptResult {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	p := x.paired.reconnect
	if p.committed {
		return searchCommitted
	}
	if x.resolved && x.plan.Received != x.paired.before.Generation ||
		x.plan.Result == peerstate.Outcome(stop) ||
		x.plan.Pending != (peerstate.Replacement{}) ||
		x.paired.policy() != nil || peerpin.CheckContext(x.ctx) != nil {
		return searchTerminal
	}
	if s != nil {
		s.pool.mu.Lock()
		closed, phase, deadline := s.pool.closed, s.stage, s.deadline
		expired := s.err == context.DeadlineExceeded ||
			err == context.DeadlineExceeded && !time.Now().Before(s.deadline)
		s.pool.mu.Unlock()
		if closed {
			return searchTerminal
		}
		// A stage timer can wake either an I/O operation or an
		// admission wait. Do not reinterpret protocol errors or
		// verification timeouts as transport failures.
		leg, ioFailure := err.(*legError)
		if expired && (ioFailure && !leg.at.Before(deadline) ||
			err == context.DeadlineExceeded) {
			switch phase {
			case waiting:
				return searchElapsed
			case helloStage, finishing:
				return searchTransport
			case authenticated:
				return searchTerminal
			}
		}
	}
	if err == peerstate.ErrBusy && x.resolved {
		return searchBusy
	}
	if err == ErrDiscoveryDeadline ||
		err == context.DeadlineExceeded && p.shared == nil &&
			p.search.clock.stage == waitingHello {
		return searchElapsed
	}
	if _, ok := err.(*legError); ok || err == ErrEvicted || err == ErrAdmission {
		return searchTransport
	}
	return searchTerminal
}

func (x *setup) endPeer(
	w *reconnectLeg, s *slot, result directResult, err error,
) (directResult, retryDecision, error) {
	cause := x.peerResult(s, err)
	p := x.paired.reconnect
	if err != nil {
		if cleanup := x.abandon(); cleanup != nil {
			err = errors.Join(err, cleanup)
			if !p.committed {
				cause = searchTerminal
			}
		}
	}
	if p.shared != nil && p.window != nil && !p.committed {
		// Do not unbind a retryable candidate while its exact leg
		// is still tearing down. Close may reenter the owner.
		s.close()
		x.owner.book.mu.Lock()
		s.pool.mu.Lock()
		if s.pool.closed {
			cause = searchTerminal
		}
		p.shared.route.table.finish(p.window, s.provisional, cause)
		s.pool.mu.Unlock()
		x.owner.book.mu.Unlock()
	}
	if err == nil {
		err = peerDeadline(w, time.Time{})
	}
	if s != nil {
		released := s.release(err == nil)
		// Shutdown can cross a blocking Close after the slot has
		// already left the admission queues.
		s.pool.mu.Lock()
		closed := s.pool.closed
		s.pool.mu.Unlock()
		if closed && !p.committed {
			cause = searchTerminal
			if !errors.Is(released, ErrShutdown) {
				released = errors.Join(released, ErrShutdown)
			}
		}
		err = errors.Join(err, released)
	}
	if err == nil {
		err = peerpin.CheckContext(x.ctx)
	}
	if err == nil {
		w.transferred.Store(true)
	} else {
		if result.recordState != nil {
			result.interrupt()
			result = directResult{}
		} else if s == nil {
			_ = w.Close()
		}
	}
	x.cancel()
	if p.shared != nil {
		p.cause = cause
		return result, retryDecision{}, err
	}
	if p.committed {
		return result, retryDecision{action: retryAttached}, err
	}
	d, final := p.search.reportFor(x, p.ticket, cause)
	return result, d, errors.Join(err, final)
}
