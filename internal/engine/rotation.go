//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerpin"
)

var ErrSamePassphrase = errors.New("choose a different passphrase")

// publish reports whether the namespace switch happened, even if
// syncing or rechecking the directory subsequently fails.
type rotationStage struct {
	file    *os.File
	info    os.FileInfo
	publish func() (bool, error)
	finish  func(bool) error
}

func (f *File) Rotate(
	ctx context.Context, o *Owner, old, next []byte,
) (*File, error) {
	return f.rotate(ctx, o, old, next, stageRotation)
}

func (f *File) rotate(
	ctx context.Context, o *Owner, old, next []byte,
	stage func(*File) (*rotationStage, error),
) (*File, error) {
	if f == nil || o == nil || o.file != f {
		return nil, ErrChanged
	}
	if len(old) == 0 || len(next) == 0 {
		return nil, ErrPassphrase
	}
	if bytes.Equal(old, next) {
		return nil, ErrSamePassphrase
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return nil, err
	}
	if err := o.CheckBrokerOwner(); err != nil {
		return nil, err
	}
	s := o.Brokers.store
	s.mu.Lock()
	defer s.mu.Unlock()
	db, ok := s.db.(*bolt.DB)
	if s.closed || !ok {
		return nil, ErrClosed
	}
	if err := f.CheckPath(); err != nil {
		return nil, err
	}
	// A changed image invalidates automatic use. A wrong passphrase
	// against an intact image leaves all current witnesses intact.
	if _, err := s.pinTableLocked(); err != nil {
		return nil, err
	}
	state, secrets, err := unlock(db, old)
	if err != nil {
		return nil, err
	}
	same := state.storeID == f.state.storeID &&
		state.identity == s.key.Identity() &&
		secrets.image == s.image
	secrets.discard()
	if !same {
		s.stopPairUse()
		return nil, ErrChanged
	}

	staged, err := stage(f)
	if err != nil {
		return nil, err
	}
	fresh, err := bolt.Open(staged.file.Name(), 0600, &bolt.Options{
		Timeout: 5 * time.Second, MaxSize: bootstrapLimit,
		OpenFile: func(string, int, os.FileMode) (*os.File, error) {
			return staged.file, nil
		},
	})
	if err != nil {
		return nil, errors.Join(err, staged.finish(false))
	}
	replacement := &File{path: f.path, fileBinding: fileBinding{
		info: staged.info, state: state,
	}}
	pins, err := s.reencrypt(fresh, replacement, next)
	if err == nil {
		err = peerpin.CheckContext(ctx)
	}
	var changed bool
	if err == nil {
		changed, err = staged.publish()
	}
	err = errors.Join(err, staged.finish(changed))
	if !changed {
		return nil, errors.Join(err, fresh.Close())
	}

	// The new passphrase is now authoritative. Never restore the old
	// file on a late error. Force a checked reopen before further use.
	s.db, s.pins, s.image = fresh, pins, replacement.image
	o.file = replacement
	if err = errors.Join(err, db.Close()); err != nil {
		return replacement, errors.Join(ErrReopen, err, s.closeLocked())
	}
	return replacement, nil
}

func (s *storeContext) reencrypt(
	db *bolt.DB, f *File, next []byte,
) (pinCipher, error) {
	var zero pinCipher
	wire, err := s.key.Identity().MarshalBinary()
	if err != nil {
		return zero, err
	}
	err = s.db.View(func(tx *bolt.Tx) error {
		b, table, err := s.load(tx)
		if err != nil {
			s.stopPairUse()
			return err
		}
		if err := s.checkLedger(table, s.ledger); err != nil {
			return err
		}
		h := storeHeader{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
		open := func(k string) ([]byte, error) {
			return s.pins.cipher.DecryptWithAD(b.Get([]byte(k)), h.ad(k, wire))
		}
		ed, err := open("ed25519")
		if err != nil {
			return err
		}
		defer clear(ed)
		ml, err := open("mldsa65")
		if err != nil {
			return err
		}
		defer clear(ml)
		snapshot := storeSnapshot{
			id: h.id, ed: ed, ml: ml, pins: table,
			ledger: s.ledger, services: s.services, client: &s.client,
		}
		// Distinct databases. Keep all borrowed input live through commit.
		return db.Update(func(dst *bolt.Tx) error {
			if err := snapshot.write(dst, next); err != nil {
				return err
			}
			f.image = storeImage(dst.Bucket([]byte(storeBucket)))
			return nil
		})
	})
	if err != nil {
		return zero, err
	}
	if err := db.Sync(); err != nil {
		return zero, err
	}
	state, secrets, err := unlock(db, next)
	if err != nil {
		return zero, err
	}
	defer secrets.discard()
	if state != f.state || secrets.image != f.image {
		return zero, ErrChanged
	}
	return secrets.pins, nil
}
