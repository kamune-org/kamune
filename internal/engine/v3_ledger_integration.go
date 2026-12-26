//go:build kamune_v3_integration

package engine

import (
	"context"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Test-only storage port. Cloning a handle never permits two live
// session coordinators in the same open context. The test adapter
// supplies only private state transitions, never client callbacks.
type V3TestLedger struct{ *testLedgerOwner }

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
	if !testing.Testing() || p.testLedgerOwner == nil {
		return ErrV3TestOnly
	}
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.claimed || s.closed || !s.key.SameActive(s.key) {
		return ErrV3Closed
	}
	table := s.memory
	if s.db != nil {
		if err := s.db.View(func(tx *bolt.Tx) error {
			var err error
			_, table, err = s.load(tx)
			return err
		}); err != nil {
			return err
		}
	}
	if pin != nil && !s.matches(table, *pin) {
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
	return s.updateLocked(context.Background(), v3Change{pin: pin, apply: edit})
}
