//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"context"
	"sync/atomic"

	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Carry the application's exact approval across asynchronous scheduling.
// A reviewed installation is never reconstructed from its latest revision.
type V3ServiceReview struct {
	store     *v3Store
	ticket    atomic.Pointer[v3Ticket]
	candidate attest.PublicIdentity
	before    servicepin.Snapshot
	replace   bool
}

func (o V3Owner) ReviewService(
	before servicepin.Snapshot, candidate attest.PublicIdentity, replace bool,
) (*V3ServiceReview, error) {
	if err := o.CheckBrokerOwner(); err != nil {
		return nil, err
	}
	return &V3ServiceReview{store: o.Brokers.store, before: before,
		candidate: candidate, replace: replace}, nil
}

// Bind before DNS, dialing or releasing a credential. The engine then
// rechecks this same snapshot through adoption under the store lock.
func (r *V3ServiceReview) bind(s *v3Store, t *v3Ticket) error {
	if r == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[t]
	if r.store != s || p == nil || p.target.automatic ||
		r.before != p.before.Snapshot || r.candidate != p.want.pin ||
		r.replace != (p.action == servicepin.Replace) ||
		!r.ticket.CompareAndSwap(nil, t) {
		s.retireRequest(t)
		return ErrV3ServiceTrust
	}
	return nil
}

// A broker can commit at Ready even if invitation registration then fails.
func (r *V3ServiceReview) Committed() bool {
	t := r.ticket.Load()
	return t != nil && t.committed.Load()
}

// Only an explicitly selected new listening operation can replace a pin.
// Keep the approved setup for the winning channel and its first RID.
func (b V3Brokers) Issue(
	ctx context.Context, t V3BrokerTarget, id attest.PublicIdentity,
) (V3BrokerSetup, error) {
	if t.Role != V3Listen || t.Automatic {
		return V3BrokerSetup{}, ErrV3ServiceTrust
	}
	if t.Review == nil || !t.Review.replace {
		return b.Begin(ctx, t, id)
	}
	q, err := b.Replace(ctx, t, id)
	if err != nil {
		return V3BrokerSetup{}, err
	}
	setup, err := b.Approve(q, id)
	if err == nil {
		err = t.Review.bind(b.store, setup.ticket)
	}
	if err != nil {
		return V3BrokerSetup{}, err
	}
	return setup, nil
}
