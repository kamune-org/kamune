//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/relaywire"
)

// Explicit, single-chat selection. No enrollment, application token
// or standing registration. The store checks both the association and
// the pair epoch before any network operation.
func (a *V3TestApplication) OpenRelay(
	ctx context.Context, target engine.V3TestRelayTarget,
	previous *V3TestBrokerChat, deny bool, registered func(),
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	listen := target.Mode == relaywire.Create
	if !listen && target.Mode != relaywire.Join {
		return zero, ErrRouting
	}
	pin, err := a.relay.peers.pins.Snapshot(ctx)
	if err != nil {
		return zero, err
	}
	if pin.Number == 0 {
		return zero, ErrRouting
	}
	verify := a.verify
	if previous != nil {
		// An unchanged pair still runs the full verifier after the
		// handshake proofs and the independent peer constraints.
		local := a.relay.peers.owner.book.key.Identity()
		role := V3TestBrokerDial
		if listen {
			role = V3TestBrokerListen
		}
		verify = func(ctx context.Context, c V3TestBrokerComparison) error {
			if !c.Pinned || c.Local != local || c.Candidate != pin.Identity ||
				c.Contact != pin.Contact || c.Role != role {
				return ErrVerification
			}
			return peerpin.CheckContext(ctx)
		}
	}
	dirs := relayDirections{listen: listen, dial: !listen}
	r, err := a.relay.chooseRelay(ctx, pin.Identity, target, dirs,
		verify, previous == nil)
	if err != nil {
		return zero, err
	}
	defer r.close()
	if r.choice.pin != pin {
		return zero, ErrPinChanged
	}
	if listen && registered != nil {
		r.registered = sync.OnceFunc(registered)
	}
	if previous != nil {
		search, err := r.interrupted(ctx, *previous, deny)
		if err != nil {
			return zero, err
		}
		//nolint:contextcheck // interrupted bound this search to ctx.
		return search.run()
	}
	if !listen {
		return r.dialNew(ctx, deny)
	}
	if err := r.local.acquire(ctx, verify); err != nil {
		return zero, err
	}
	defer func() { <-r.local.peers.pending }()
	x, w, at, err := r.forward(deny, time.Time{})
	if err != nil {
		return zero, err
	}
	defer x.owner.drivers.Done()
	chat, _, err := r.attach(x, w, at)
	return chat, err
}

// One discovery-only listener for one interrupted chat. Unlike the
// standing service it processes one candidate at a time, retaining
// the original pending slot and the original stable window.
func (r *relayRoute) resumeListener(
	q *ownedSearch,
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	done := make(chan waitResult, 1)
	go func() {
		outcome := q.awaitShared()
		if outcome != waitAttached {
			r.cancel()
		}
		done <- outcome
	}()
	for {
		if !time.Now().Before(q.wait.end) {
			return zero, ErrDiscoveryDeadline
		}
		chat, again, err := r.candidate(q)
		if err == nil {
			if <-done != waitAttached {
				chat.Interrupt()
				return zero, ErrRouting
			}
			return chat, nil
		}
		if !again {
			return zero, err
		}
		select {
		case <-r.ctx.Done():
			return zero, r.ctx.Err()
		case <-time.After(min(time.Until(q.wait.end),
			250*time.Millisecond+rand.N(50*time.Millisecond+1))):
		}
	}
}

func (r *relayRoute) candidate(
	q *ownedSearch,
) (V3TestBrokerChat, bool, error) {
	var zero V3TestBrokerChat
	prior := q.loss.prior
	x, w, at, err := r.forward(prior.DenyFallback, q.wait.end)
	if err != nil {
		cause := relayFailure(err, listener, time.Time{})
		return zero, cause == searchTransport, err
	}
	defer x.owner.drivers.Done()
	chat, _, err := r.attach(x, w, at)
	return q.acceptCandidate(x, chat, err)
}

func (q *ownedSearch) acceptCandidate(
	x *setup, chat V3TestBrokerChat, err error,
) (V3TestBrokerChat, bool, error) {
	var zero V3TestBrokerChat
	p := x.paired.reconnect
	if err != nil {
		// An authenticated unrelated New cannot spend the wait.
		unrelated := p.window == nil && x.resolved &&
			x.plan.Mode == peerstate.Fresh &&
			x.plan.Received == p.shared.choice.before.Generation &&
			errors.Is(err, ErrOutcome)
		return zero, unrelated || p.cause == searchBusy ||
			p.cause == searchTransport || p.cause == searchElapsed, err
	}
	// The outcome may be fallback New. Match the authenticated
	// request and its live wait, never the resulting session ID.
	if p.window != q.wait || p.search != q || !p.committed ||
		x.plan.Requested != q.loss.prior.Requested {
		chat.Interrupt()
		return zero, false, ErrRouting
	}
	return chat, false, nil
}
