//go:build kamune_v3_integration

package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Test-only storage port. Cloning a handle never permits two live
// session coordinators in the same open context. The test adapter
// supplies only private state transitions, never client callbacks.
type V3TestLedger struct {
	*testLedgerOwner
	contact peerpin.Contact
}

// ForContact narrows contact inspection and route selection without
// allocating another coordinator or granting another ledger claim.
func (p V3TestLedger) ForContact(
	ref peerpin.Contact,
) (V3TestLedger, peerpin.Owner, error) {
	if !testing.Testing() || p.testLedgerOwner == nil ||
		ref == (peerpin.Contact{}) {
		return V3TestLedger{}, nil, peerpin.ErrChanged
	}
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.claimed || s.closed || !s.key.SameActive(s.key) {
		return V3TestLedger{}, nil, ErrV3Closed
	}
	p.contact = ref
	return p, v3Contact{store: s, ref: ref}, nil
}

type testLedgerOwner struct {
	store   *v3Context
	claimed bool
}

func (p V3TestLedger) Claim(k peercred.Key, scope *peerpin.Scope) error {
	if !testing.Testing() || p.testLedgerOwner == nil {
		return ErrV3TestOnly
	}
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || p.claimed || s.scope != scope || !s.key.SameActive(k) {
		return peerpin.ErrChanged
	}
	p.claimed = true
	return nil
}

// Read checks the complete stored image before exposing a short-lived
// clone of the live ledger. Unpinned reads are for owner setup only.
func (p V3TestLedger) Read(
	pin *peerpin.Revision, inspect func(*peerstate.Ledger) error,
) error {
	return p.read(pin, false, inspect)
}

// InspectContact checks the original snapshot including absence before
// first enrollment. An empty slot is never authorization for a session,
// a mutation or an ordinary pinned Read.
func (p V3TestLedger) InspectContact(
	pin peerpin.Revision, inspect func(*peerstate.Ledger) error,
) error {
	if pin.Contact != p.contact {
		return peerpin.ErrChanged
	}
	return p.read(&pin, true, inspect)
}

func (p V3TestLedger) read(
	pin *peerpin.Revision, allowEmpty bool, inspect func(*peerstate.Ledger) error,
) error {
	if !testing.Testing() || p.testLedgerOwner == nil {
		return ErrV3TestOnly
	}
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.claimed || s.closed || !s.key.SameActive(s.key) {
		return ErrV3Closed
	}
	table, err := s.pinTableLocked()
	if err != nil {
		return err
	}
	if allowEmpty && pin != nil && pin.Number == 0 {
		_, exists := table.find(pin.Contact)
		if exists || pin.Scope != s.scope || !pin.ValidFor(s.key) {
			return peerpin.ErrChanged
		}
	} else if pin != nil && !s.matches(table, *pin) {
		return peerpin.ErrChanged
	}
	if err := s.checkLedger(table, s.ledger); err != nil {
		return err
	}
	copy := s.ledger.Clone()
	defer copy.Discard()
	return inspect(copy)
}

// Required maintenance outlives handshake cancellation. The owner
// checks the original context inside the serialized business decision.
func (p V3TestLedger) Apply(
	pin *peerpin.Revision, edit func(*peerstate.Ledger) error,
) error {
	if !testing.Testing() || p.testLedgerOwner == nil {
		return ErrV3TestOnly
	}
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.claimed {
		return ErrV3Closed
	}
	// A failed maintenance transaction cannot leave route decisions
	// running between release of the store and fencing the peer owner.
	// The owner returns protocol refusals separately from store faults.
	var editErr error
	change := v3Change{pin: pin}
	if edit != nil {
		change.apply = func(l *peerstate.Ledger) error {
			editErr = edit(l)
			return editErr
		}
	}
	err := s.updateLocked(context.Background(), change)
	if err != nil && editErr == nil && !errors.Is(err, peerpin.ErrChanged) {
		s.stopPairUse()
	}
	return err
}

// Replace consumes a separately approved selection. Removing the
// relationship also removes the authority to retry any of its IDs.
func (p V3TestLedger) Replace(
	ctx context.Context, pin peerpin.Revision, before peerstate.PairRevision,
	next attest.PublicIdentity,
) error {
	if !testing.Testing() || p.testLedgerOwner == nil ||
		p.contact != pin.Contact ||
		pin.Number == 0 || pin.Identity != before.Remote {
		return peerpin.ErrChanged
	}
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.claimed {
		return ErrV3Closed
	}
	return s.updateLocked(ctx, v3Change{
		pin:     &pin,
		replace: &v3Pin{contact: p.contact, identity: next, number: pin.Number + 1},
		apply:   func(l *peerstate.Ledger) error { return l.Forget(before) },
	})
}
