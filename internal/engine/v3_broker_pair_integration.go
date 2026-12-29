//go:build kamune_v3_integration

package engine

import (
	"context"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Opaque evidence of the originally selected relationship and grant.
// No root, service operation, registration ID or session eligibility.
// The store invalidates all copies of this contact revision together.
type V3TestBrokerPair struct {
	testBrokerSecret
	epoch     *v3PairEpoch
	limit     *testBrokerTrialLimit
	authority V3TestBrokerAuthority
}

func (a V3TestBrokerAuthority) selected(
	p V3TestLedger, selected V3TestBrokerTarget, ch V3TestBrokerChannel,
) bool {
	b := a.active
	if b == nil || b.trial || p.testLedgerOwner == nil || p.store == nil ||
		b.gate != &p.store.trust.gate ||
		ch != b.channel || selected.Role != ch.Role {
		return false
	}
	t, err := selected.target()
	if err != nil || t.ref != b.target.ref || t.role != b.target.role ||
		t.operation != b.target.operation ||
		t.address.Key() != b.target.address.Key() {
		return false
	}
	// Automatic affects setup enrollment only. An explicit selection
	// must satisfy any independent constraint in the selected address.
	want, err := t.expectations()
	return err == nil && want.matches(ch.Identity)
}

// Capture under the same store lock as pin, image and ledger validation.
// The caller holds the peer book, never a broker channel or writer lock.
func (p V3TestLedger) CaptureBrokerPair(
	ctx context.Context, pin peerpin.Revision, selected V3TestBrokerTarget,
	a V3TestBrokerAuthority, ch V3TestBrokerChannel, id [32]byte,
) (V3TestBrokerPair, error) {
	var zero V3TestBrokerPair
	if !testing.Testing() || !a.selected(p, selected, ch) {
		return zero, ErrV3Grant
	}
	if pin.Contact != p.contact || pin.Number == 0 {
		return zero, peerpin.ErrChanged
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return zero, err
	}
	if _, err := a.Decide(ch, id); err != nil {
		return zero, err
	}
	var got V3TestBrokerPair
	err := p.Read(&pin, func(l *peerstate.Ledger) error {
		epoch, err := p.store.pairEpoch(ctx, pin, l.Peers[pin.Identity])
		if err != nil {
			return err
		}
		got = V3TestBrokerPair{epoch: epoch, authority: a}
		return nil
	})
	if err != nil {
		return zero, err
	}
	if _, err := got.Decide(a, ch, id); err != nil {
		return zero, err
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return zero, err
	}
	return got, nil
}

// CaptureDirectPair requires no service grant. The epoch can only
// invalidate a direct path, never authorize a peer or a session.
func (p V3TestLedger) CaptureDirectPair(
	ctx context.Context, pin peerpin.Revision,
) (peerstate.PairRevision, <-chan struct{}, error) {
	var zero peerstate.PairRevision
	if !testing.Testing() || p.testLedgerOwner == nil || p.store == nil ||
		pin.Contact != p.contact || pin.Number == 0 {
		return zero, nil, peerpin.ErrChanged
	}
	var e *v3PairEpoch
	err := p.Read(&pin, func(l *peerstate.Ledger) error {
		var err error
		e, err = p.store.pairEpoch(ctx, pin, l.Peers[pin.Identity])
		return err
	})
	if err != nil {
		return zero, nil, err
	}
	return e.before, e.done, nil
}

// Direct paths and service selections observe the same original
// contact epoch. Only a validated ledger read may install a witness.
func (s *v3Context) pairEpoch(
	ctx context.Context, pin peerpin.Revision, r *peerstate.Relationship,
) (*v3PairEpoch, error) {
	if r == nil || !r.Automatic(r.PairRevision) {
		return nil, peerstate.ErrEligibility
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return nil, err
	}
	ref := pin.Contact
	if w := s.pairUse[ref]; w != nil &&
		(w.pin != pin || !r.Automatic(w.before)) {
		s.stopContact(ref)
		return nil, peerstate.ErrStale
	}
	if s.pairUse == nil {
		s.pairUse = make(map[peerpin.Contact]*v3PairEpoch)
	}
	if s.pairUse[ref] == nil {
		s.pairUse[ref] = &v3PairEpoch{
			done: make(chan struct{}), pin: pin, before: r.PairRevision,
		}
	}
	return s.pairUse[ref], nil
}

// Only meaningful inside the original owner's validated ledger read.
// Cleanly resolved checks do not change the captured authorization.
func (p V3TestBrokerPair) Automatic(r *peerstate.Relationship) bool {
	return p.Done() != nil && !servicePathLost(p.Done()) &&
		p.limit.check() == nil &&
		r != nil && r.Automatic(p.epoch.before)
}

func (p V3TestBrokerPair) Done() <-chan struct{} {
	if p.epoch == nil {
		return nil
	}
	return p.epoch.done
}

// Recheck the captured activation before allocating an order. Prepare
// and release additionally prove that the consuming channel is that
// exact activation.
func (p V3TestBrokerPair) Current() (time.Time, error) {
	b := p.authority.active
	if b == nil {
		return time.Time{}, ErrV3Grant
	}
	return p.Decide(p.authority, b.channel, b.id)
}

// No store access here. First sample the exact grant's decision time.
// Poll irreversible loss synchronously after that sample. The caller
// also checks local policy, operation and channel budgets at this time.
func (p V3TestBrokerPair) Decide(
	a V3TestBrokerAuthority, ch V3TestBrokerChannel, id [32]byte,
) (time.Time, error) {
	if p.Done() == nil || a != p.authority {
		return time.Time{}, ErrV3Grant
	}
	at, err := a.Decide(ch, id)
	if err != nil {
		return time.Time{}, err
	}
	if servicePathLost(p.Done()) {
		return time.Time{}, peerstate.ErrStale
	}
	if err := p.limit.check(); err != nil {
		return time.Time{}, err
	}
	return at, nil
}

// Check the contact and pair before spending any network work on a
// replacement channel. No service grant, RID or caller right is issued
// here. The setup separately checks the original deployment revision.
func (p V3TestLedger) CheckBrokerRestart(
	ctx context.Context, pin peerpin.Revision, prior V3TestBrokerPair,
	restart V3TestBrokerRestart,
) error {
	q := restart.request
	if q == nil || q.used.Load() || q.old != prior.authority.active ||
		p.testLedgerOwner == nil || q.old.gate != &p.store.trust.gate ||
		!servicePathLost(q.old.revoked) ||
		servicePathLost(q.old.lost) || prior.epoch == nil || pin != prior.epoch.pin {
		return ErrV3Grant
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return err
	}
	return p.Read(&pin, func(l *peerstate.Ledger) error {
		if q.used.Load() {
			return ErrV3Grant
		}
		if pin.Contact != p.contact || prior.epoch != p.store.pairUse[p.contact] ||
			!prior.Automatic(l.Peers[pin.Identity]) {
			return peerstate.ErrStale
		}
		return peerpin.CheckContext(ctx)
	})
}

// Capture again under the successor activation. An independently
// authenticated channel with the same public identity is insufficient.
// Refuse an intervening suspension even after clearance, and never
// modify the original choice or give its outstanding orders new rights.
func (p V3TestLedger) RebindBrokerPair(
	ctx context.Context, pin peerpin.Revision, prior V3TestBrokerPair,
	a V3TestBrokerAuthority, ch V3TestBrokerChannel, id [32]byte,
) (V3TestBrokerPair, error) {
	var zero V3TestBrokerPair
	before, next := prior.authority.active, a.active
	if before == nil || next == nil || next.previous != before.setup ||
		next.lost != before.lost || next.current != before.current ||
		next.id != before.id || ch.Role != V3TestListen ||
		prior.epoch == nil || prior.epoch.pin != pin {
		return zero, ErrV3Grant
	}
	if servicePathLost(prior.Done()) {
		return zero, peerstate.ErrStale
	}
	target := V3TestBrokerTarget{Address: next.target.address,
		Installation: next.target.ref, Role: V3TestListen, Automatic: true}
	fresh, err := p.CaptureBrokerPair(ctx, pin, target, a, ch, id)
	if err != nil {
		return zero, err
	}
	if fresh.epoch != prior.epoch {
		return zero, peerstate.ErrStale
	}
	return fresh, nil
}
