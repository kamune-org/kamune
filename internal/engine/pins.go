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
	ErrClosed    = errors.New("v3 identity context is closed")
	ErrUncertain = errors.New("uncertain v3 commit, reopen required")
)

// Only the validated writer uses this interface. Never accept an injected
// client backend here. Tests exercise failures around real transactions.
type database interface {
	View(func(*bolt.Tx) error) error
	Update(func(*bolt.Tx) error) error
	IsReadOnly() bool
	Close() error
}

// Every handle, including a copy, shares a single owner lifetime.
type profileStore struct{ *storeContext }

type storeContext struct {
	db      database
	notice  chan struct{}
	warning string
	scope   *peerpin.Scope
	pairUse map[peerpin.Contact]*pairEpoch
	memory  pinTable
	trust   trust
	storeSecrets
	mu     sync.Mutex
	app    uint8
	closed bool
}

func newStore(db *bolt.DB, secrets storeSecrets) *profileStore {
	// Preserve the authenticated source image separately. Any active
	// row is unclean in this run. A later update persists that fact.
	secrets.ledger.Restart()
	return &profileStore{&storeContext{
		db: db, scope: peerpin.NewScope(secrets.key), storeSecrets: secrets,
	}}
}

// Only an explicit incognito context creates memory-only state. No path,
// passphrase, persistent contact or previous signing key is consulted.
func newMemory() (*profileStore, error) {
	key, err := peercred.Generate()
	if err != nil {
		return nil, err
	}
	return &profileStore{&storeContext{
		scope: peerpin.NewScope(key), storeSecrets: storeSecrets{
			key: key, ledger: peerstate.NewLedger(key.Identity()),
			services: servicepin.New(),
		},
	}}, nil
}

func (s *profileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeLocked()
}

func (s *storeContext) closeLocked() error {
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

type contact struct {
	store *storeContext
	ref   peerpin.Contact
}

func (s *profileStore) pinsFor(ref peerpin.Contact) peerpin.Owner {
	return contact{store: s.storeContext, ref: ref}
}

func (p contact) check(ctx context.Context) error {
	s := p.store
	if s.closed || !s.key.SameActive(s.key) {
		return ErrClosed
	}
	if p.ref == (peerpin.Contact{}) {
		return peerpin.ErrChanged
	}
	return peerpin.CheckContext(ctx)
}

func (p contact) Snapshot(ctx context.Context) (peerpin.Revision, error) {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if err := p.check(ctx); err != nil {
		return peerpin.Revision{}, err
	}
	return p.snapshotLocked(ctx)
}

func (s *storeContext) load(tx *bolt.Tx) (*bolt.Bucket, pinTable, error) {
	b, err := storeLayout(tx)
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
	if storeImage(b) != s.image {
		return nil, nil, ErrChanged
	}
	return b, table, nil
}

// A failed image read cannot leave an earlier automatic-use witness
// live. Hold the store lock through all decisions based on this table.
func (s *storeContext) pinTableLocked() (pinTable, error) {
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

func (p contact) snapshotLocked(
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

func (p contact) Commit(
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
	pin := peerPin{contact: p.ref, identity: id, number: 1}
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

func (p contact) enrollLocked(ctx context.Context, pin peerPin) error {
	return p.store.updateLocked(ctx, storeChange{enroll: &pin})
}
