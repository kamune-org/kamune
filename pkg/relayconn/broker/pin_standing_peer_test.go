//go:build kamune_v3_integration

package broker

import (
	"context"
	"sync"

	"github.com/kamune-org/kamune/internal/peer"
)

// Kept by the caller-side driver across successful restores. A terminal
// signaling loss stops new work but cannot cancel an independent path.
// Count workers from every generation, separately from unread outcomes.
type pinStandingPeer struct {
	redacted
	listener peer.V3BrokerStanding
	mu       sync.Mutex
	workers  int
	draining bool
}

func (p *pinStandingPeer) hold() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.draining {
		return false
	}
	p.workers++
	return true
}

func (p *pinStandingPeer) release() {
	p.mu.Lock()
	p.workers--
	closeNow := p.draining && p.workers == 0
	p.mu.Unlock()
	if closeNow {
		p.listener.Close()
	}
}

func (p *pinStandingPeer) drain() {
	p.mu.Lock()
	p.draining = true
	closeNow := p.workers == 0
	p.mu.Unlock()
	if closeNow {
		p.listener.Close()
	}
}

// Only an active standing handle can add a wait. The underlying peer
// owns its clock independently of this registration or any successor.
func (s *pinStanding) wait(
	ctx context.Context, previous peer.V3BrokerChat, deny bool,
) (peer.V3BrokerWait, error) {
	var zero peer.V3BrokerWait
	if s == nil || s.self != s || s.control.finished.Load() {
		return zero, errAssociation
	}
	select {
	case <-s.done:
		return zero, errClosed
	default:
	}
	return s.origin.peer.listener.Wait(ctx, previous, deny)
}

func (r *pinStandingRun) runPeer(a *pinLaunch) pinStandingResult {
	defer r.peer.release()
	defer a.dropUnusedPair()
	var result pinStandingResult
	result.chat, result.err = r.peer.listener.Accept(a.pair.path, r.verify,
		func(ctx context.Context) (peer.V3BrokerStream, error) {
			stream, err := a.openPair(ctx)
			result.transport = err == nil
			return stream, err
		})
	return result
}

// The retirement job and result queue are independent of any local
// restoration decision. An unused offer is also bounded by the original
// owner's, caller's, pairing's and preference's stop signals.
func (r *pinStandingRun) releasePeer(offer *pinStandingOffer) {
	if offer == nil || !r.transferred(offer) {
		r.peer.drain()
	}
}

// A later unrelated setup or shutdown prevents use of the old socket
// even when no one consumes the offer. Reserve the generation through
// the matching restore itself, including its publication decision.
func (r *pinStandingRun) transferred(offer *pinStandingOffer) bool {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		r.seat.watch.WaitForDispatch(stop, r.listener.control.stopped)
	}()
	defer func() { close(stop); <-done }()
	d := r.p.driver
	select {
	case <-offer.done:
		return offer.transferred
	case <-offer.superseded:
	case <-d.endpoint.stop:
	case <-d.paths.life.Done():
	case <-done:
	}
	return false
}
