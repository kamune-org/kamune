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

var ErrServices = errors.New("invalid v3 deployment pins")

// The endpoint associations, complete remote pins and revisions are
// authenticated together. No persistent peer row depends on them.
func (h storeHeader) serviceAD(local []byte) []byte {
	return append(h.ad("services", local), 1)
}

func (p pinCipher) loadServices(
	b *bolt.Bucket, ad []byte,
) (servicepin.Book, error) {
	raw, err := p.cipher.DecryptWithAD(b.Get([]byte("services")), ad)
	if err != nil {
		return servicepin.Book{}, ErrServices
	}
	defer clear(raw)
	book, err := servicepin.Decode(raw)
	if err != nil {
		return servicepin.Book{}, ErrServices
	}
	return book, nil
}

func (p pinCipher) saveServices(
	b *bolt.Bucket, local attest.PublicIdentity, next servicepin.Book,
) error {
	wire, err := local.MarshalBinary()
	if err != nil {
		return ErrServices
	}
	raw, err := next.Encode()
	if err != nil {
		return ErrServices
	}
	defer clear(raw)
	h := storeHeader{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
	sealed := p.cipher.EncryptWithAD(raw, h.serviceAD(wire))
	return b.Put([]byte("services"), sealed)
}

// A snapshot is an exact precondition, including its open lifetime.
// It never authorizes a trust decision, registration or role switch.
type serviceRevision struct {
	scope *peerpin.Scope
	servicepin.Snapshot
}

func (s *storeContext) serviceCheck(ctx context.Context) error {
	if s.closed || s.scope == nil || !s.key.SameActive(s.key) {
		s.retireServices()
		return ErrClosed
	}
	return peerpin.CheckContext(ctx)
}

// Hold the context lock from the first check through projection of the
// snapshot. Keep validation copies separate from live peer ownership.
func (s *storeContext) checkServiceImage(ctx context.Context) error {
	if err := s.serviceCheck(ctx); err != nil {
		return err
	}
	table, err := s.pinTableLocked()
	if err != nil {
		return err
	}
	if err := s.checkLedger(table, s.ledger); err != nil {
		return err
	}
	return s.serviceCheck(ctx)
}

func (s *profileStore) lookupService(
	ctx context.Context, key serviceaddr.Key,
) (servicepin.Installation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkServiceImage(ctx); err != nil {
		return servicepin.Installation{}, err
	}
	return s.services.Lookup(key)
}

func (s *profileStore) servicePin(
	ctx context.Context, ref servicepin.Installation, key serviceaddr.Key,
) (serviceRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkServiceImage(ctx); err != nil {
		return serviceRevision{}, err
	}
	view, err := s.services.Snapshot(ref, key)
	if err != nil {
		return serviceRevision{}, err
	}
	return serviceRevision{Snapshot: view, scope: s.scope}, nil
}

// Keep the winning attempt alive through the last recheck. Even late
// cancellation cannot undo a durable decision or retain stale channels.
func (s *storeContext) commitServiceLocked(
	ctx context.Context, before serviceRevision,
	action servicepin.Action, id attest.PublicIdentity, d *serviceDecision,
) (serviceRevision, error) {
	var zero serviceRevision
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
	if d.winner != nil {
		d.winner.committed.Store(true)
	}
	s.serviceChanged(before.Snapshot, after, d.winner)
	if err := s.checkDecision(ctx, d); err != nil {
		return zero, err
	}
	return serviceRevision{Snapshot: after, scope: s.scope}, nil
}

func (s *storeContext) writeServices(
	ctx context.Context, next servicepin.Book, d *serviceDecision,
) error {
	var image [32]byte
	committing := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		b, table, err := s.load(tx)
		if err != nil {
			s.stopPairUse()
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
		image = storeImage(b)
		if err := s.checkDecision(ctx, d); err != nil {
			return err
		}
		committing = true
		return nil
	})
	if err != nil {
		if committing {
			return errors.Join(ErrUncertain, err, s.closeLocked())
		}
		return err
	}
	s.image = image
	return nil
}
