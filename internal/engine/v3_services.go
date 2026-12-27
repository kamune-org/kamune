package engine

import (
	"context"
	"errors"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var ErrV3Services = errors.New("invalid v3 deployment pins")

// The endpoint associations, complete remote pins and revisions are
// authenticated together. No persistent peer row depends on them.
func (h v3Header) serviceAD(local []byte) []byte {
	return append(h.ad("services", local), 1)
}

func (p v3PinCipher) loadServices(
	b *bolt.Bucket, ad []byte,
) (servicepin.Book, error) {
	raw, err := p.cipher.DecryptWithAD(b.Get([]byte("services")), ad)
	if err != nil {
		return servicepin.Book{}, ErrV3Services
	}
	defer clear(raw)
	book, err := servicepin.Decode(raw)
	if err != nil {
		return servicepin.Book{}, ErrV3Services
	}
	return book, nil
}

func (p v3PinCipher) saveServices(
	b *bolt.Bucket, local attest.PublicIdentity, next servicepin.Book,
) error {
	wire, err := local.MarshalBinary()
	if err != nil {
		return ErrV3Services
	}
	raw, err := next.Encode()
	if err != nil {
		return ErrV3Services
	}
	defer clear(raw)
	h := v3Header{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
	sealed := p.cipher.EncryptWithAD(raw, h.serviceAD(wire))
	return b.Put([]byte("services"), sealed)
}

// A snapshot is an exact precondition, including its open lifetime.
// It never authorizes a trust decision, registration or role switch.
type v3ServiceRevision struct {
	scope *peerpin.Scope
	servicepin.Snapshot
}

func (s *v3Context) serviceCheck(ctx context.Context) error {
	if s.closed || s.scope == nil || !s.key.SameActive(s.key) {
		s.retireServices()
		return ErrV3Closed
	}
	return peerpin.CheckContext(ctx)
}

// Hold the context lock from the first check through projection of the
// snapshot. Keep validation copies separate from live peer ownership.
func (s *v3Context) checkServiceImage(ctx context.Context) error {
	if err := s.serviceCheck(ctx); err != nil {
		return err
	}
	table := s.memory
	if s.db != nil {
		err := s.db.View(func(tx *bolt.Tx) error {
			var err error
			_, table, err = s.load(tx)
			return err
		})
		if err != nil {
			return err
		}
	}
	if err := s.checkLedger(table, s.ledger); err != nil {
		return err
	}
	return s.serviceCheck(ctx)
}

func (s *v3Store) lookupService(
	ctx context.Context, key serviceaddr.Key,
) (servicepin.Installation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkServiceImage(ctx); err != nil {
		return servicepin.Installation{}, err
	}
	return s.services.Lookup(key)
}

func (s *v3Store) servicePin(
	ctx context.Context, ref servicepin.Installation, key serviceaddr.Key,
) (v3ServiceRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkServiceImage(ctx); err != nil {
		return v3ServiceRevision{}, err
	}
	view, err := s.services.Snapshot(ref, key)
	if err != nil {
		return v3ServiceRevision{}, err
	}
	return v3ServiceRevision{Snapshot: view, scope: s.scope}, nil
}

// Test-only mutation without a winning channel. It must still retire
// conflicting approvals and existing channels under this same lock.
func (s *v3Store) commitService(
	ctx context.Context, before v3ServiceRevision,
	action servicepin.Action, id attest.PublicIdentity,
) (v3ServiceRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitServiceLocked(ctx, before, action, id, &v3Decision{})
}

// Keep the winning attempt alive through the last recheck. Even late
// cancellation cannot undo a durable decision or retain stale channels.
func (s *v3Context) commitServiceLocked(
	ctx context.Context, before v3ServiceRevision,
	action servicepin.Action, id attest.PublicIdentity, d *v3Decision,
) (v3ServiceRevision, error) {
	var zero v3ServiceRevision
	if err := s.checkDecision(ctx, d); err != nil {
		return zero, err
	}
	if before.scope != s.scope {
		return zero, servicepin.ErrChanged
	}
	next, after, err := s.services.Apply(before.Snapshot, action, id)
	if err != nil {
		return zero, err
	}
	switch {
	case s.db == nil || after == before.Snapshot:
		// Even an empty Bolt Update advances its transaction ID.
		if err := s.checkServiceImage(ctx); err != nil {
			return zero, err
		}
		if err := s.checkDecision(ctx, d); err != nil {
			return zero, err
		}
	default:
		if err := s.writeServices(ctx, next, d); err != nil {
			return zero, err
		}
	}
	s.services = next
	s.serviceChanged(before.Snapshot, after, d.winner)
	if err := s.checkDecision(ctx, d); err != nil {
		return zero, err
	}
	return v3ServiceRevision{Snapshot: after, scope: s.scope}, nil
}

func (s *v3Context) writeServices(
	ctx context.Context, next servicepin.Book, d *v3Decision,
) error {
	var image [32]byte
	committing := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		b, table, err := s.load(tx)
		if err != nil {
			return err
		}
		if err := s.checkLedger(table, s.ledger); err != nil {
			return err
		}
		if err := s.checkDecision(ctx, d); err != nil {
			return err
		}
		if err := s.pins.saveServices(b, s.key.Identity(), next); err != nil {
			return err
		}
		image = v3Image(b)
		if err := s.checkDecision(ctx, d); err != nil {
			return err
		}
		committing = true
		return nil
	})
	if err != nil {
		if committing {
			return errors.Join(ErrV3Uncertain, err, s.closeLocked())
		}
		return err
	}
	s.image = image
	return nil
}
