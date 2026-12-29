package engine

import (
	"context"
	"errors"
	"math"
	"slices"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// One lazy witness per active contact in this store.
// No root, token or ownership rights. Only the store closes done.
// An old reader can never follow the store to a newer witness.
type pairEpoch struct {
	done   chan struct{}
	pin    peerpin.Revision
	before peerstate.PairRevision
}

func (s *storeContext) stopPairUse() {
	for ref := range s.pairUse {
		s.stopContact(ref)
	}
}

func (s *storeContext) stopContact(ref peerpin.Contact) {
	close(s.pairUse[ref].done)
	delete(s.pairUse, ref)
}

// Check even a failed edit before validation, persistence or publication.
// An orphaned check can block the same revision. Ordinary checkpoints
// and active checks leave a confirmed pair's authority unchanged.
func (s *storeContext) checkPairUse(table pinTable, next *peerstate.Ledger) {
	for ref, live := range s.pairUse {
		id := live.pin.Identity
		old, after := s.ledger.Peers[id], next.Peers[id]
		if !s.matches(table, live.pin) || old == nil || after == nil ||
			!old.Automatic(live.before) || !after.Automatic(live.before) ||
			old.Root != after.Root {
			s.stopContact(ref)
		}
	}
}

// Only trusted internal transitions may stage ledger edits. Pin approval
// commits earlier and independently. A new pin and the unchanged ledger
// must be resealed together because the peer AD includes sealed pins.
type storeChange struct {
	enroll  *peerPin
	replace *peerPin
	pin     *peerpin.Revision
	apply   func(*peerstate.Ledger) error
}

func (s *storeContext) matches(
	table pinTable, pin peerpin.Revision,
) bool {
	i, ok := table.find(pin.Contact)
	return ok && pin.Scope == s.scope && pin.ValidFor(s.key) &&
		table[i].identity == pin.Identity && pin.Number == table[i].number
}

func (s *storeContext) checkLedger(
	table pinTable, l *peerstate.Ledger,
) error {
	if err := l.Validate(); err != nil {
		s.stopPairUse()
		return err
	}
	if l.Local != s.key.Identity() || !table.covers(l) {
		s.stopPairUse()
		return ErrPeers
	}
	return nil
}

// Hold the context lock across validation, staging and publication.
// No callback may reenter the store or perform network I/O. Staging
// borrows are invalid after return, including on a successful commit.
func (s *storeContext) updateLocked(
	ctx context.Context, change storeChange,
) error {
	if s.closed || !s.key.SameActive(s.key) {
		return ErrClosed
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return err
	}
	var next *peerstate.Ledger
	defer func() { next.Discard() }()
	var pins pinTable
	var image [32]byte
	committing := false
	stage := func(b *bolt.Bucket, table pinTable) error {
		if err := s.checkLedger(table, s.ledger); err != nil {
			return err
		}
		if err := peerpin.CheckContext(ctx); err != nil {
			return err
		}
		switch {
		case change.replace != nil:
			pin, replacement := change.pin, change.replace
			if pin == nil || !s.matches(table, *pin) ||
				change.apply == nil || change.enroll != nil ||
				pin.Number == math.MaxUint64 || replacement.number != pin.Number+1 ||
				pin.Contact != replacement.contact ||
				replacement.identity == s.key.Identity() ||
				table.contains(replacement.identity) {
				return peerpin.ErrChanged
			}
			if _, err := replacement.identity.MarshalBinary(); err != nil {
				return peerpin.ErrChanged
			}
			i, _ := table.find(pin.Contact)
			table = slices.Clone(table)
			table[i] = *replacement
		case change.enroll != nil:
			candidate := peerpin.Revision{
				Scope: s.scope, Contact: change.enroll.contact,
				Identity: change.enroll.identity, Number: 1,
			}
			if change.enroll.number != 1 || change.apply != nil || change.pin != nil ||
				!candidate.ValidFor(s.key) {
				return peerpin.ErrChanged
			}
			var err error
			table, err = table.insert(*change.enroll)
			if err != nil {
				return err
			}
		case change.apply == nil:
			return ErrPeers
		case change.pin != nil && !s.matches(table, *change.pin):
			return peerpin.ErrChanged
		}
		next = s.ledger.Clone()
		var editErr error
		if change.apply != nil {
			editErr = change.apply(next)
		}
		if change.replace == nil {
			s.checkPairUse(table, next)
		}
		if editErr != nil {
			return editErr
		}
		if next.Floor < s.ledger.Floor || s.ledger.Uncertain && !next.Uncertain {
			return peerstate.ErrTime
		}
		if err := s.checkLedger(table, next); err != nil {
			return err
		}
		if b != nil {
			if change.enroll != nil || change.replace != nil {
				if err := s.pins.save(b, table); err != nil {
					return err
				}
			}
			if err := s.pins.savePeers(b, next); err != nil {
				return err
			}
			image = storeImage(b)
		}
		if err := peerpin.CheckContext(ctx); err != nil {
			return err
		}
		pins = table
		committing = true
		return nil
	}
	if s.db == nil {
		if err := stage(nil, s.memory); err != nil {
			return err
		}
		if change.enroll != nil || change.replace != nil {
			clear(s.memory)
			s.memory = pins
		}
	} else {
		err := s.db.Update(func(tx *bolt.Tx) error {
			b, table, err := s.load(tx)
			if err != nil {
				s.stopPairUse()
				return err
			}
			return stage(b, table)
		})
		if err != nil {
			if committing {
				return errors.Join(ErrUncertain, err, s.closeLocked())
			}
			return err
		}
		s.image = image
	}
	if change.replace != nil {
		s.checkPairUse(pins, next)
	}
	s.ledger.Discard()
	s.ledger = next.Clone()
	return nil
}
