//go:build kamune_v3_integration || kamune_v3_profile

package engine

import (
	"encoding/hex"
	"errors"
	"runtime"
	"time"

	bolt "go.etcd.io/bbolt"
)

// V3File carries a single selection through the client prompt.
// It contains no secrets and cannot authorize an unlock by itself.
type V3File struct {
	path string
	v3FileBinding
}

func (f *V3File) Account() string {
	return hex.EncodeToString(f.state.storeID[:])
}

func clientPlatform() error {
	if err := fileAccess(); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "darwin", "linux", "windows":
		return nil
	default:
		return ErrV3Reopen
	}
}

// InitializeV3File uses the normal checked promotion on all platforms.
// In particular the Windows writer needs ReOpenFile share restrictions.
func InitializeV3File(path string, pass []byte) (*V3File, error) {
	if err := clientPlatform(); err != nil {
		return nil, err
	}
	f := &V3File{path: path}
	if err := createV3Bound(path, pass, &f.v3FileBinding); err != nil {
		return nil, err
	}
	return f, nil
}

// Inspect the bounded layout read-only before even asking a keychain.
// A structurally valid file is still untrusted until full verification.
func InspectV3File(path string) (*V3File, error) {
	if err := clientPlatform(); err != nil {
		return nil, err
	}
	loc, err := pinV3(path, false)
	if err != nil {
		return nil, err
	}
	file, err := loc.open(false)
	if err != nil {
		return nil, errors.Join(err, loc.close())
	}
	db, err := openV3Reader(file)
	if err != nil {
		return nil, errors.Join(err, loc.close())
	}
	f := &V3File{path: path}
	f.info, err = file.Stat()
	if err == nil {
		err = db.View(func(tx *bolt.Tx) error {
			b, err := v3Layout(tx)
			if err != nil {
				return err
			}
			f.capture(b)
			return loc.check(f.info)
		})
	}
	if err = errors.Join(err, db.Close(), loc.close()); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *V3File) Open(pass []byte) (V3FileOwner, error) {
	if err := fileAccess(); err != nil {
		return V3FileOwner{}, err
	}
	if f == nil || f.info == nil {
		return V3FileOwner{}, ErrV3Changed
	}
	c, err := prepareV3Bound(f.path, pass, promoteV3, &f.v3FileBinding)
	if err != nil {
		return V3FileOwner{}, err
	}
	return f.owner(c.finish(pass, 5*time.Second))
}

func (f *V3File) owner(s *v3Store, err error) (V3FileOwner, error) {
	o, err := fileOwner(s, err)
	if err == nil {
		o.file = f
	}
	return o, err
}

func (f *V3File) CheckPath() error {
	if err := fileAccess(); err != nil {
		return err
	}
	if f == nil || f.info == nil {
		return ErrV3Changed
	}
	loc, err := pinV3(f.path, false)
	if err != nil {
		return errors.Join(ErrV3Changed, err)
	}
	return errors.Join(loc.check(f.info), loc.close())
}

// CheckUnlock leaves the old owner live on wrong passphrase. Transfer
// repeats this check after draining, since shutdown can commit records.
// No second open and no release of the exclusive writer in between.
func (f *V3File) CheckUnlock(o V3FileOwner, pass []byte) error {
	_, err := f.refresh(o, pass, false)
	return err
}

func (f *V3File) Transfer(
	o V3FileOwner, pass []byte,
) (V3FileOwner, error) {
	return f.refresh(o, pass, true)
}

func (f *V3File) refresh(
	o V3FileOwner, pass []byte, transfer bool,
) (V3FileOwner, error) {
	var zero V3FileOwner
	if len(pass) == 0 {
		return zero, ErrV3Passphrase
	}
	if f == nil || o.file != f {
		return zero, ErrV3Changed
	}
	s, err := o.fileStore()
	if err != nil {
		return zero, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	db, ok := s.db.(*bolt.DB)
	if !ok || s.closed {
		return zero, ErrV3Closed
	}
	if err := f.CheckPath(); err != nil {
		return zero, err
	}
	state, secrets, err := unlockV3(db, pass)
	if err != nil {
		return zero, err
	}
	if state.storeID != f.state.storeID || state.identity != s.key.Identity() ||
		secrets.image != s.image {
		secrets.discard()
		return zero, ErrV3Changed
	}
	if err := f.CheckPath(); err != nil || !transfer {
		secrets.discard()
		return zero, err
	}
	s.db = nil
	if err := s.closeLocked(); err != nil {
		secrets.discard()
		return zero, errors.Join(err, db.Close())
	}
	return f.owner(newV3Store(db, secrets), nil)
}
