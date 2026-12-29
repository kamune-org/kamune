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
type ServiceReview struct {
	store     *profileStore
	ticket    atomic.Pointer[serviceTicket]
	candidate attest.PublicIdentity
	before    servicepin.Snapshot
	replace   bool
}

func (o Owner) ReviewService(
	before servicepin.Snapshot, candidate attest.PublicIdentity, replace bool,
) (*ServiceReview, error) {
	if err := o.CheckBrokerOwner(); err != nil {
		return nil, err
	}
	return &ServiceReview{store: o.Brokers.store, before: before,
		candidate: candidate, replace: replace}, nil
}

// Bind before DNS, dialing or releasing a credential. The engine then
// rechecks this same snapshot through adoption under the store lock.
func (r *ServiceReview) bind(s *profileStore, t *serviceTicket) error {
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
		return ErrServiceTrust
	}
	return nil
}

// A broker can commit at Ready even if invitation registration then fails.
func (r *ServiceReview) Committed() bool {
	t := r.ticket.Load()
	return t != nil && t.committed.Load()
}

// Only an explicitly selected new listening operation can replace a pin.
// Keep the approved setup for the winning channel and its first RID.
func (b Brokers) Issue(
	ctx context.Context, t BrokerTarget, id attest.PublicIdentity,
) (BrokerSetup, error) {
	if t.Role != Listen || t.Automatic {
		return BrokerSetup{}, ErrServiceTrust
	}
	if t.Review == nil || !t.Review.replace {
		return b.Begin(ctx, t, id)
	}
	q, err := b.Replace(ctx, t, id)
	if err != nil {
		return BrokerSetup{}, err
	}
	setup, err := b.Approve(q, id)
	if err == nil {
		err = t.Review.bind(b.store, setup.ticket)
	}
	if err != nil {
		return BrokerSetup{}, err
	}
	return setup, nil
}
