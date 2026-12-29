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
type BrokerRestart struct {
	brokerSecret
	request *brokerRestart
}

type brokerRestart struct {
	old  *brokerAuthority
	used atomic.Bool
}

func (a BrokerAuthority) SignalLoss(
	ch BrokerChannel, id [32]byte,
) (BrokerRestart, error) {
	var zero BrokerRestart
	if _, err := a.Decide(ch, id); err != nil {
		return zero, err
	}
	b := a.active
	if ch.Role != Listen || !b.current.Associated() ||
		!b.restarting.CompareAndSwap(false, true) {
		return zero, ErrGrant
	}
	return BrokerRestart{request: &brokerRestart{old: b}}, nil
}

// A new channel inherits no credentials or counters. Remember only
// constraints on the socket, setup and channel identities. Retain no
// chain of past activations.
type brokerPredecessor struct {
	setup   *serviceTicket
	lost    <-chan struct{}
	attempt BrokerAttempt
	channel [16]byte
}

func (p *brokerPredecessor) accepts(
	next BrokerAttempt, lost <-chan struct{},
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
func (r BrokerRestart) Begin(
	ctx context.Context, retired BrokerGrant,
) (BrokerSetup, error) {
	var zero BrokerSetup
	at := time.Now()
	q, b := r.request, retired.binding
	if q == nil || !q.used.CompareAndSwap(false, true) || b == nil {
		return zero, ErrGrant
	}
	old, s := q.old, b.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if !b.activated || old.gate != &s.trust.gate ||
		old.revoked != b.grant.done || old.channel != b.channel ||
		!servicePathLost(old.revoked) || servicePathLost(old.lost) {
		return zero, ErrGrant
	}
	target := old.target
	target.automatic = true
	p, err := s.planService(ctx, target)
	if err != nil {
		return zero, err
	}
	if p.before != old.current || p.before.Identity() != old.channel.Identity {
		return zero, ErrServiceTrust
	}
	if err = p.want.add(expectation{pin: p.before.Identity()}); err != nil {
		return zero, err
	}
	p.action = servicepin.Use
	t, err := s.issue(ctx, p, handshake, at)
	if err != nil {
		return zero, err
	}
	return BrokerSetup{
		store: s, ticket: t,
		restart: &brokerPredecessor{
			setup: old.setup, lost: old.lost,
			attempt: old.channel.BrokerAttempt, channel: old.channel.Channel,
		},
	}, nil
}
