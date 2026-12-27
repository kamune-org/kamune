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
type pinStandingPeerV3 struct {
	v3Redacted
	listener peer.V3TestBrokerStanding
	mu       sync.Mutex
	workers  int
	draining bool
}

func (p *pinStandingPeerV3) hold() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.draining {
		return false
	}
	p.workers++
	return true
}

func (p *pinStandingPeerV3) release() {
	p.mu.Lock()
	p.workers--
	closeNow := p.draining && p.workers == 0
	p.mu.Unlock()
	if closeNow {
		p.listener.Close()
	}
}

func (p *pinStandingPeerV3) drain() {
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
func (s *pinStandingV3) wait(
	ctx context.Context, previous peer.V3TestBrokerChat, deny bool,
) (peer.V3TestBrokerWait, error) {
	var zero peer.V3TestBrokerWait
	if s == nil || s.self != s || s.control.finished.Load() {
		return zero, errV3Association
	}
	select {
	case <-s.done:
		return zero, errV3Closed
	default:
	}
	return s.origin.peer.listener.Wait(ctx, previous, deny)
}

func (r *pinStandingRunV3) runPeer(a *pinLaunchV3) pinStandingResultV3 {
	defer r.peer.release()
	defer a.dropUnusedPair()
	var result pinStandingResultV3
	result.chat, result.err = r.peer.listener.Accept(a.pair.path, r.verify,
		func(ctx context.Context) (peer.V3TestBrokerStream, error) {
			stream, err := a.openPair(ctx)
			result.transport = err == nil
			return stream, err
		})
	return result
}

// The retirement job and result queue are independent of any local
// restoration decision. An unused offer is also bounded by the original
// owner's, caller's, pairing's and preference's stop signals.
func (r *pinStandingRunV3) releasePeer(offer *pinStandingOfferV3) {
	if offer == nil || !r.transferred(offer) {
		r.peer.drain()
	}
}

// A later unrelated setup or shutdown prevents use of the old socket
// even when no one consumes the offer. Reserve the generation through
// the matching restore itself, including its publication decision.
func (r *pinStandingRunV3) transferred(offer *pinStandingOfferV3) bool {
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
