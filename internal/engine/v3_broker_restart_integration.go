//go:build kamune_v3_integration

package engine

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/servicepin"
)

// SignalLoss is a local transition on a still-verified listener. The
// protocol owner holds its channel lock across this call and retirement.
// No received packet, uncertain operation or closed grant can mint it.
// Possession permits one attempt at setup, never a registration.
type V3TestBrokerRestart struct {
	testBrokerSecret
	request *testBrokerRestart
}

type testBrokerRestart struct {
	old  *testBrokerAuthority
	used atomic.Bool
}

func (a V3TestBrokerAuthority) SignalLoss(
	ch V3TestBrokerChannel, id [32]byte,
) (V3TestBrokerRestart, error) {
	var zero V3TestBrokerRestart
	if _, err := a.Decide(ch, id); err != nil {
		return zero, err
	}
	b := a.active
	if ch.Role != V3TestListen || !b.current.Associated() ||
		!b.restarting.CompareAndSwap(false, true) {
		return zero, ErrV3Grant
	}
	return V3TestBrokerRestart{request: &testBrokerRestart{old: b}}, nil
}

// A new channel inherits no credentials or counters. Remember only
// constraints on the socket, setup and channel identities. Retain no
// chain of past activations.
type testBrokerPredecessor struct {
	setup   *v3Ticket
	lost    <-chan struct{}
	attempt V3TestBrokerAttempt
	channel [16]byte
}

func (p *testBrokerPredecessor) accepts(
	next V3TestBrokerAttempt, lost <-chan struct{},
) bool {
	if p == nil {
		return true
	}
	old := p.attempt
	return p.lost == lost && next.Role == old.Role &&
		next.Local == old.Local && next.Remote == old.Remote &&
		next.Socket == old.Socket && next.Attempt != old.Attempt
}

// Consume even on failure. Do not infer approval from the current
// identity alone. Compare the original post-adoption pin, revision,
// installation, endpoint association and open lifetime inside the
// same transaction that issues the new automatic setup.
func (r V3TestBrokerRestart) Begin(
	ctx context.Context, retired V3TestBrokerGrant,
) (V3TestBrokerSetup, error) {
	var zero V3TestBrokerSetup
	at := time.Now()
	q, b := r.request, retired.binding
	if q == nil || !q.used.CompareAndSwap(false, true) || b == nil {
		return zero, ErrV3Grant
	}
	old, s := q.old, b.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if !b.activated || old.gate != &s.trust.gate ||
		old.revoked != b.grant.done || old.channel != b.channel ||
		!servicePathLost(old.revoked) || servicePathLost(old.lost) {
		return zero, ErrV3Grant
	}
	target := old.target
	target.automatic = true
	p, err := s.planService(ctx, target)
	if err != nil {
		return zero, err
	}
	if p.before != old.current || p.before.Identity() != old.channel.Identity {
		return zero, ErrV3ServiceTrust
	}
	if err = p.want.add(v3Expectation{pin: p.before.Identity()}); err != nil {
		return zero, err
	}
	p.action = servicepin.Use
	t, err := s.issue(ctx, p, v3Handshake, at)
	if err != nil {
		return zero, err
	}
	return V3TestBrokerSetup{
		store: s, ticket: t,
		restart: &testBrokerPredecessor{
			setup: old.setup, lost: old.lost,
			attempt: old.channel.V3TestBrokerAttempt, channel: old.channel.Channel,
		},
	}, nil
}
