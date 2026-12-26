package engine

import (
	"context"
	"errors"
	"sync"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var (
	ErrV3Closed    = errors.New("v3 identity context is closed")
	ErrV3Uncertain = errors.New("uncertain v3 pin commit, reopen required")
)

// Only the validated writer uses this interface. Never accept an injected
// client backend here. Tests exercise failures around real transactions.
type v3Database interface {
	View(func(*bolt.Tx) error) error
	Update(func(*bolt.Tx) error) error
	IsReadOnly() bool
	Close() error
}

// Every handle, including a copy, shares a single owner lifetime.
type v3Store struct{ *v3Context }

type v3Context struct {
	db     v3Database
	scope  *peerpin.Scope
	memory v3PinTable
	v3Secrets
	mu     sync.Mutex
	closed bool
}

func newV3Store(db *bolt.DB, secrets v3Secrets) *v3Store {
	return &v3Store{&v3Context{
		db: db, scope: peerpin.NewScope(secrets.key), v3Secrets: secrets,
	}}
}

// Only an explicit incognito context creates memory-only state. No path,
// passphrase, persistent contact or previous signing key is consulted.
func newV3Memory() (*v3Store, error) {
	key, err := peercred.Generate()
	if err != nil {
		return nil, err
	}
	return &v3Store{&v3Context{
		scope: peerpin.NewScope(key), v3Secrets: v3Secrets{key: key},
	}}, nil
}

func (s *v3Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeLocked()
}

func (s *v3Context) closeLocked() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.key.Close()
	s.scope = nil
	s.pins = v3PinCipher{}
	clear(s.memory)
	s.memory = nil
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

type v3Contact struct {
	store *v3Context
	ref   peerpin.Contact
}

func (s *v3Store) pinsFor(ref peerpin.Contact) peerpin.Owner {
	return v3Contact{store: s.v3Context, ref: ref}
}

func (p v3Contact) check(ctx context.Context) error {
	s := p.store
	if s.closed || !s.key.SameActive(s.key) {
		return ErrV3Closed
	}
	if p.ref == (peerpin.Contact{}) {
		return peerpin.ErrChanged
	}
	return peerpin.CheckContext(ctx)
}

func (p v3Contact) Snapshot(ctx context.Context) (peerpin.Revision, error) {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if err := p.check(ctx); err != nil {
		return peerpin.Revision{}, err
	}
	return p.snapshotLocked(ctx)
}

func (s *v3Context) load(tx *bolt.Tx) (*bolt.Bucket, v3PinTable, error) {
	b, err := v3Layout(tx)
	if err != nil {
		return nil, nil, err
	}
	table, err := s.pins.load(b, s.key.Identity())
	return b, table, err
}

func (p v3Contact) snapshotLocked(
	ctx context.Context,
) (peerpin.Revision, error) {
	s := p.store
	table := s.memory
	if s.db != nil {
		err := s.db.View(func(tx *bolt.Tx) error {
			var err error
			_, table, err = s.load(tx)
			return err
		})
		if err != nil {
			return peerpin.Revision{}, err
		}
	}
	r := peerpin.Revision{Scope: s.scope, Contact: p.ref}
	if i, ok := table.find(p.ref); ok {
		r.Number = 1
		r.Identity = table[i].identity
	}
	if err := p.check(ctx); err != nil {
		return peerpin.Revision{}, err
	}
	return r, nil
}

func (p v3Contact) Commit(
	ctx context.Context, before peerpin.Revision, id attest.PublicIdentity,
) (peerpin.Revision, error) {
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero peerpin.Revision
	if err := p.check(ctx); err != nil {
		return zero, err
	}
	after := peerpin.Revision{
		Scope: s.scope, Contact: p.ref, Number: 1, Identity: id,
	}
	if before.Scope != s.scope || before.Contact != p.ref ||
		!before.ValidFor(s.key) || !after.ValidFor(s.key) {
		return zero, peerpin.ErrChanged
	}
	if before.Number != 0 {
		// Even an empty Bolt Update would advance the transaction ID.
		current, err := p.snapshotLocked(ctx)
		if err != nil {
			return zero, err
		}
		if current != before || current != after {
			return zero, peerpin.ErrChanged
		}
		return current, nil
	}
	pin := v3Pin{contact: p.ref, identity: id}
	if err := p.enrollLocked(ctx, pin); err != nil {
		return zero, err
	}
	// Cancellation after the commit decision stops this handshake but
	// cannot erase the independent enrollment.
	if err := p.check(ctx); err != nil {
		return zero, err
	}
	return after, nil
}

func (p v3Contact) enrollLocked(ctx context.Context, pin v3Pin) error {
	s := p.store
	if s.db == nil {
		next, err := s.memory.insert(pin)
		if err != nil {
			return err
		}
		if err := p.check(ctx); err != nil {
			return err
		}
		s.memory = next
		return nil
	}
	// Re-read every entry inside the write transaction. Absence must
	// still hold, even if a concurrent approver selected the same key.
	committing := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		b, table, err := s.load(tx)
		if err != nil {
			return err
		}
		next, err := table.insert(pin)
		if err != nil {
			return err
		}
		if err := s.pins.save(b, next); err != nil {
			return err
		}
		if err := p.check(ctx); err != nil {
			return err
		}
		committing = true
		return nil
	})
	if err != nil && committing {
		// Bolt attempted commit. Never return a pin, sign, retry a write
		// or read through any alias until a fresh validated open.
		return errors.Join(ErrV3Uncertain, err, s.closeLocked())
	}
	return err
}
