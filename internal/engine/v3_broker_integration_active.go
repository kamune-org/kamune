//go:build kamune_v3_integration

package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/peercred"
)

// An activated owner needs no store transaction to recheck its grant.
// No mutable table, signing API or callback crosses this boundary.
type V3TestBrokerAuthority struct{ active *testBrokerAuthority }

type testBrokerAuthority struct {
	gate          *sync.RWMutex
	setup         *v3Ticket
	previous      *v3Ticket
	current       v3ServiceRevision
	restarting    atomic.Bool
	target        v3ServiceTarget
	lost, revoked <-chan struct{}
	signer        peercred.Key
	channel       V3TestBrokerChannel
	id            [32]byte
	trial         bool // use only with the issuing reconnect attempt
}

// Transfer once. Afterwards the protocol owner alone tracks activity
// and record budgets. A stale initial lookup cannot reset or terminate
// a channel which has since refreshed its idle clock.
func (g V3TestBrokerGrant) Activate(
	ctx context.Context, ch V3TestBrokerChannel,
) (V3TestBrokerAuthority, [32]byte, error) {
	var zero V3TestBrokerAuthority
	b := g.binding
	if !testing.Testing() || b == nil || b.channel != ch {
		return zero, [32]byte{}, ErrV3Grant
	}
	s := b.store
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := b.initialID(ctx)
	if err != nil {
		return zero, [32]byte{}, err
	}
	live := s.trust.live[b.grant]
	b.activated = true
	return V3TestBrokerAuthority{&testBrokerAuthority{
		gate: &s.trust.gate, lost: live.permit.pathDone,
		setup: live.permit.setup, target: b.target,
		current: live.current, previous: b.previous, trial: b.trial != nil,
		revoked: b.grant.done, signer: s.key, channel: ch, id: id,
	}}, id, nil
}

// Decide from the locked channel. The returned instant is the
// authorization decision. Enforce channel idle, traffic limits and
// all applicable operation cutoffs there as well. Never acquire an
// owner lock or touch the store from inside the read section.
func (a V3TestBrokerAuthority) Decide(
	ch V3TestBrokerChannel, id [32]byte,
) (time.Time, error) {
	b := a.active
	if !testing.Testing() || b == nil || b.id != id || b.channel != ch ||
		!b.signer.SameActive(b.signer) {
		return time.Time{}, ErrV3Grant
	}
	b.gate.RLock()
	defer b.gate.RUnlock()
	now := time.Now()
	if b.restarting.Load() ||
		servicePathLost(b.lost) || servicePathLost(b.revoked) ||
		now.Before(ch.First) ||
		!now.Before(ch.First.Add(time.Duration(ch.Age)*time.Second)) {
		return time.Time{}, ErrV3Grant
	}
	return now, nil
}
