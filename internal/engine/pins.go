package engine

import (
	"context"
	"errors"
	"sync"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var (
	ErrV3Closed    = errors.New("v3 identity context is closed")
	ErrV3Uncertain = errors.New("uncertain v3 commit, reopen required")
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
	db      v3Database
	notice  chan struct{}
	warning string
	scope   *peerpin.Scope
	pairUse map[peerpin.Contact]*v3PairEpoch
	memory  v3PinTable
	trust   v3Trust
	v3Secrets
	mu     sync.Mutex
	app    uint8
	closed bool
}

func newV3Store(db *bolt.DB, secrets v3Secrets) *v3Store {
	// Preserve the authenticated source image separately. Any active
	// row is unclean in this run. A later update persists that fact.
	secrets.ledger.Restart()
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
		scope: peerpin.NewScope(key), v3Secrets: v3Secrets{
			key: key, ledger: peerstate.NewLedger(key.Identity()),
			services: servicepin.New(),
		},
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
	if s.notice != nil && s.warning == "" {
		close(s.notice)
	}
	s.stopPairUse()
	s.retireServices()
	s.discard()
	s.scope = nil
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
	if err != nil {
		return nil, nil, err
	}
	// Never overwrite the live ledger from this verification copy.
	l, err := s.pins.loadPeers(b, s.key.Identity(), table)
	if err != nil {
		return nil, nil, err
	}
	l.Discard()
	// This includes the entire sealed deployment table authenticated
	// at unlock or committed by this writer. Its live value is immutable.
	if v3Image(b) != s.image {
		return nil, nil, ErrV3Changed
	}
	return b, table, nil
}

// A failed image read cannot leave an earlier automatic-use witness
// live. Hold the store lock through all decisions based on this table.
func (s *v3Context) pinTableLocked() (v3PinTable, error) {
	table := s.memory
	if s.db != nil {
		err := s.db.View(func(tx *bolt.Tx) error {
			var err error
			_, table, err = s.load(tx)
			return err
		})
		if err != nil {
			s.stopPairUse()
			return nil, err
		}
	}
	return table, nil
}

func (p v3Contact) snapshotLocked(
	ctx context.Context,
) (peerpin.Revision, error) {
	s := p.store
	table, err := s.pinTableLocked()
	if err != nil {
		return peerpin.Revision{}, err
	}
	r := peerpin.Revision{Scope: s.scope, Contact: p.ref}
	if i, ok := table.find(p.ref); ok {
		r.Number = table[i].number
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
		if current != before || current.Identity != id {
			return zero, peerpin.ErrChanged
		}
		return current, nil
	}
	pin := v3Pin{contact: p.ref, identity: id, number: 1}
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
	return p.store.updateLocked(ctx, v3Change{enroll: &pin})
}
