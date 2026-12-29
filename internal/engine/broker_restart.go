//go:build !kamune_v3_profile || kamune_v3_integration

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
type V3BrokerRestart struct {
	v3BrokerSecret
	request *v3BrokerRestart
}

type v3BrokerRestart struct {
	old  *v3BrokerAuthority
	used atomic.Bool
}

func (a V3BrokerAuthority) SignalLoss(
	ch V3BrokerChannel, id [32]byte,
) (V3BrokerRestart, error) {
	var zero V3BrokerRestart
	if _, err := a.Decide(ch, id); err != nil {
		return zero, err
	}
	b := a.active
	if ch.Role != V3Listen || !b.current.Associated() ||
		!b.restarting.CompareAndSwap(false, true) {
		return zero, ErrV3Grant
	}
	return V3BrokerRestart{request: &v3BrokerRestart{old: b}}, nil
}

// A new channel inherits no credentials or counters. Remember only
// constraints on the socket, setup and channel identities. Retain no
// chain of past activations.
type v3BrokerPredecessor struct {
	setup   *v3Ticket
	lost    <-chan struct{}
	attempt V3BrokerAttempt
	channel [16]byte
}

func (p *v3BrokerPredecessor) accepts(
	next V3BrokerAttempt, lost <-chan struct{},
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
func (r V3BrokerRestart) Begin(
	ctx context.Context, retired V3BrokerGrant,
) (V3BrokerSetup, error) {
	var zero V3BrokerSetup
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
	return V3BrokerSetup{
		store: s, ticket: t,
		restart: &v3BrokerPredecessor{
			setup: old.setup, lost: old.lost,
			attempt: old.channel.V3BrokerAttempt, channel: old.channel.Channel,
		},
	}, nil
}
