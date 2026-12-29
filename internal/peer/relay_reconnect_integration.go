//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Classify only the authenticated refusal itself. A malformed reply,
// ambiguous registration outcome or mixed failure cannot advance an
// index. One live drop witness owns the pool listener's only search.
func relayFailure(err error, side role, cutoff time.Time) attemptResult {
	//nolint:errorlint // Only a direct, authenticated refusal is decisive.
	if refusal, ok := err.(*relayconn.V3TestRefusalError); ok {
		switch refusal.Reason {
		case relaywire.NotFound:
			if side == dialer {
				return searchMissing
			}
		case relaywire.InUse:
			if side == dialer || !cutoff.IsZero() {
				return searchOccupied
			}
			return searchTransport
		case relaywire.Full, relaywire.Expired:
			return searchTransport
		default:
			return searchTerminal
		}
	}
	//nolint:errorlint // Do not mask an independent failure at expiry.
	if err == context.DeadlineExceeded && !cutoff.IsZero() &&
		!time.Now().Before(cutoff) {
		return searchElapsed
	}
	if transportError(err) {
		return searchTransport
	}
	return searchTerminal
}

type relayReconnect struct {
	ctx       context.Context
	listening chan byte
	route     *relayRoute
	search    *ownedSearch
	next      retryDecision
	started   atomic.Bool
}

func (r *relayRoute) interrupted(
	ctx context.Context, previous V3TestBrokerChat, deny bool,
) (*relayReconnect, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, ErrState
	}
	cause, err := previous.r.dropCause()
	if err != nil {
		return nil, err
	}
	wire := previous.r.wire
	if leg, ok := wire.(*reconnectLeg); ok {
		wire = leg.carrier
	}
	w, ok := wire.(relayCarrier)
	if !ok || !r.create.Matches(w.origin) && !r.join.Matches(w.origin) {
		return nil, ErrRouting
	}
	q, d, err := r.local.peers.owner.rediscover(
		ctx, previous.r, previous.id, cause, r.choice, deny,
	)
	if err != nil {
		return nil, err
	}
	return &relayReconnect{
		ctx: ctx, route: r, search: q, next: d, listening: make(chan byte, 1),
	}, nil
}

// The caller owns the entire search. Each iteration obtains a fresh
// proof, authenticated registration and carrier. Only service setup
// and the wait for a first Message inherit the phase deadline.
func (a *relayReconnect) run() (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	if !a.started.CompareAndSwap(false, true) {
		return zero, ErrState
	}
	q, r, ctx := a.search, a.route, a.ctx
	// A delegated wait already belongs to the standing listener.
	// It needs a timer, never a second connection or admission slot.
	exclusive := r.choice.shared != nil && !r.choice.shared.standing
	if q.wait == nil || exclusive {
		b := r.local
		if err := b.acquire(ctx, r.verify); err != nil {
			if q.wait == nil {
				q.stopQueued(a.next.ticket)
			}
			return zero, err
		}
		defer func() { <-b.peers.pending }()
	}
	for {
		d := a.next
		if q.wait != nil {
			if exclusive {
				return r.resumeListener(q)
			}
			// The single standing listener delivers the peer channel
			// exactly once, alongside unrelated incoming chats.
			if q.awaitShared() == waitAttached {
				return zero, nil
			}
			return zero, ErrDiscoveryDeadline
		}
		if d.ticket == nil {
			return zero, ErrRouting
		}
		if d.delay > 0 {
			select {
			case <-ctx.Done():
				q.stopQueued(d.ticket)
				return zero, ctx.Err()
			case <-r.ctx.Done():
				q.stopQueued(d.ticket)
				return zero, ErrRouting
			case <-time.After(min(d.delay, d.remaining)):
			}
		}
		x, cutoff, next, err := q.prepare(ctx, d.ticket, r.choice)
		if err != nil {
			return zero, err
		}
		if x == nil {
			a.next = next
			continue
		}
		chat, next, err := a.trial(x, cutoff)
		a.next = next
		if next.action == retryAttached || next.action == retryStop ||
			next.action == retryNone {
			if err == nil && next.action != retryAttached {
				err = ErrDiscoveryDeadline
			}
			return chat, err
		}
	}
}

func (a *relayReconnect) trial(
	x *setup, cutoff time.Time,
) (V3TestBrokerChat, retryDecision, error) {
	var zero V3TestBrokerChat
	if err := x.enter(); err != nil {
		next, cleanup := x.failRoute(searchTerminal)
		return zero, next, errors.Join(err, cleanup)
	}
	defer x.owner.drivers.Done()
	r := a.route
	stop := x.watchPaired()
	ctx, cancel := context.WithDeadline(x.ctx, cutoff)
	w, err := r.open(ctx, x)
	var at time.Time
	if err == nil {
		if x.side == listener {
			select {
			case a.listening <- a.next.index:
			default:
			}
			if r.registered != nil {
				r.registered()
			}
			at, err = w.Accept(ctx)
		} else {
			at = w.Registered()
		}
	}
	if err == nil {
		err = peerpin.CheckContext(ctx)
	}
	cancel()
	stop()
	if err != nil {
		if w.V3TestConn != nil {
			_ = w.Close()
		}
		next, cleanup := x.failRoute(relayFailure(err, x.side, cutoff))
		return zero, next, errors.Join(err, cleanup)
	}
	return r.attach(x, w, at)
}
