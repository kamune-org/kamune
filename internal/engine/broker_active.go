//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/peercred"
)

// An activated owner needs no store transaction to recheck its grant.
// No mutable table, signing API or callback crosses this boundary.
type BrokerAuthority struct{ active *brokerAuthority }

type brokerAuthority struct {
	gate          *sync.RWMutex
	setup         *serviceTicket
	previous      *serviceTicket
	current       serviceRevision
	restarting    atomic.Bool
	target        serviceTarget
	lost, revoked <-chan struct{}
	signer        peercred.Key
	channel       BrokerChannel
	id            [32]byte
	trial         bool // use only with the issuing reconnect attempt
}

// Transfer once. Afterwards the protocol owner alone tracks activity
// and record budgets. A stale initial lookup cannot reset or terminate
// a channel which has since refreshed its idle clock.
func (g BrokerGrant) Activate(
	ctx context.Context, ch BrokerChannel,
) (BrokerAuthority, [32]byte, error) {
	var zero BrokerAuthority
	b := g.binding
	if b == nil || b.channel != ch {
		return zero, [32]byte{}, ErrGrant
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
	return BrokerAuthority{&brokerAuthority{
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
func (a BrokerAuthority) Decide(
	ch BrokerChannel, id [32]byte,
) (time.Time, error) {
	b := a.active
	if b == nil || b.id != id || b.channel != ch ||
		!b.signer.SameActive(b.signer) {
		return time.Time{}, ErrGrant
	}
	b.gate.RLock()
	defer b.gate.RUnlock()
	now := time.Now()
	if b.restarting.Load() ||
		servicePathLost(b.lost) || servicePathLost(b.revoked) ||
		now.Before(ch.First) ||
		!now.Before(ch.First.Add(time.Duration(ch.Age)*time.Second)) {
		return time.Time{}, ErrGrant
	}
	return now, nil
}
