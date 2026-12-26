package engine

import (
	"context"
	"errors"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Only trusted internal transitions may stage ledger edits. Pin approval
// commits earlier and independently. A new pin and the unchanged ledger
// must be resealed together because the peer AD includes sealed pins.
type v3Change struct {
	enroll *v3Pin
	pin    *peerpin.Revision
	apply  func(*peerstate.Ledger) error
}

func (s *v3Context) matches(
	table v3PinTable, pin peerpin.Revision,
) bool {
	i, ok := table.find(pin.Contact)
	return ok && pin.Scope == s.scope && pin.ValidFor(s.key) &&
		table[i].identity == pin.Identity && pin.Number == 1
}

func (s *v3Context) checkLedger(
	table v3PinTable, l *peerstate.Ledger,
) error {
	if err := l.Validate(); err != nil {
		return err
	}
	if l.Local != s.key.Identity() || !table.covers(l) {
		return ErrV3Peers
	}
	return nil
}

// Hold the context lock across validation, staging and publication.
// No callback may reenter the store or perform network I/O. Staging
// borrows are invalid after return, including on a successful commit.
func (s *v3Context) updateLocked(ctx context.Context, change v3Change) error {
	if s.closed || !s.key.SameActive(s.key) {
		return ErrV3Closed
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return err
	}
	var next *peerstate.Ledger
	defer func() { next.Discard() }()
	var pins v3PinTable
	var image [32]byte
	committing := false
	stage := func(b *bolt.Bucket, table v3PinTable) error {
		if err := s.checkLedger(table, s.ledger); err != nil {
			return err
		}
		if err := peerpin.CheckContext(ctx); err != nil {
			return err
		}
		switch {
		case change.enroll != nil:
			candidate := peerpin.Revision{
				Scope: s.scope, Contact: change.enroll.contact,
				Identity: change.enroll.identity, Number: 1,
			}
			if change.apply != nil || change.pin != nil ||
				!candidate.ValidFor(s.key) {
				return peerpin.ErrChanged
			}
			var err error
			table, err = table.insert(*change.enroll)
			if err != nil {
				return err
			}
			if b != nil {
				if err := s.pins.save(b, table); err != nil {
					return err
				}
			}
		case change.apply == nil:
			return ErrV3Peers
		case change.pin != nil && !s.matches(table, *change.pin):
			return peerpin.ErrChanged
		}
		next = s.ledger.Clone()
		if change.apply != nil {
			if err := change.apply(next); err != nil {
				return err
			}
		}
		if next.Floor < s.ledger.Floor || s.ledger.Uncertain && !next.Uncertain {
			return peerstate.ErrTime
		}
		if err := s.checkLedger(table, next); err != nil {
			return err
		}
		if b != nil {
			if err := s.pins.savePeers(b, next); err != nil {
				return err
			}
			image = v3Image(b)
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
		if change.enroll != nil {
			clear(s.memory)
			s.memory = pins
		}
	} else {
		err := s.db.Update(func(tx *bolt.Tx) error {
			b, table, err := s.load(tx)
			if err != nil {
				return err
			}
			return stage(b, table)
		})
		if err != nil {
			if committing {
				return errors.Join(ErrV3Uncertain, err, s.closeLocked())
			}
			return err
		}
		s.image = image
	}
	s.ledger.Discard()
	s.ledger = next.Clone()
	return nil
}
