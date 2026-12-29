package engine

import (
	"encoding/hex"
	"errors"
	"runtime"
	"time"

	bolt "go.etcd.io/bbolt"
)

// File carries a single selection through the client prompt.
// It contains no secrets and cannot authorize an unlock by itself.
type File struct {
	path string
	fileBinding
}

func (f *File) Account() string {
	return hex.EncodeToString(f.state.storeID[:])
}

func clientPlatform() error {
	switch runtime.GOOS {
	case "darwin", "linux", "windows":
		return nil
	default:
		return ErrSameFileReopen
	}
}

// InitializeFile uses the normal checked promotion on all platforms.
// In particular the Windows writer needs ReOpenFile share restrictions.
func InitializeFile(path string, pass []byte) (*File, error) {
	if err := clientPlatform(); err != nil {
		return nil, err
	}
	f := &File{path: path}
	if err := createBound(path, pass, &f.fileBinding); err != nil {
		return nil, err
	}
	return f, nil
}

// Inspect the bounded layout read-only before even asking a keychain.
// A structurally valid file is still untrusted until full verification.
func InspectFile(path string) (*File, error) {
	if err := clientPlatform(); err != nil {
		return nil, err
	}
	loc, err := pinLocation(path, false)
	if err != nil {
		return nil, err
	}
	file, err := loc.open(false)
	if err != nil {
		return nil, errors.Join(err, loc.close())
	}
	db, err := openReader(file)
	if err != nil {
		return nil, errors.Join(err, loc.close())
	}
	f := &File{path: path}
	f.info, err = file.Stat()
	if err == nil {
		err = db.View(func(tx *bolt.Tx) error {
			b, err := storeLayout(tx)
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

func (f *File) Open(pass []byte) (FileOwner, error) {
	if f == nil || f.info == nil {
		return FileOwner{}, ErrChanged
	}
	c, err := prepareBound(f.path, pass, promoteFile, &f.fileBinding)
	if err != nil {
		return FileOwner{}, err
	}
	return f.owner(c.finish(pass, 5*time.Second))
}

func (f *File) owner(s *profileStore, err error) (FileOwner, error) {
	o, err := fileOwner(s, err)
	if err == nil {
		o.file = f
	}
	return o, err
}

func (f *File) CheckPath() error {
	if f == nil || f.info == nil {
		return ErrChanged
	}
	loc, err := pinLocation(f.path, false)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	return errors.Join(loc.check(f.info), loc.close())
}

// CheckUnlock leaves the old owner live on wrong passphrase. Transfer
// repeats this check after draining, since shutdown can commit records.
// No second open and no release of the exclusive writer in between.
func (f *File) CheckUnlock(o FileOwner, pass []byte) error {
	_, err := f.refresh(o, pass, false)
	return err
}

func (f *File) Transfer(
	o FileOwner, pass []byte,
) (FileOwner, error) {
	return f.refresh(o, pass, true)
}

func (f *File) refresh(
	o FileOwner, pass []byte, transfer bool,
) (FileOwner, error) {
	var zero FileOwner
	if len(pass) == 0 {
		return zero, ErrPassphrase
	}
	if f == nil || o.file != f {
		return zero, ErrChanged
	}
	s, err := o.fileStore()
	if err != nil {
		return zero, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	db, ok := s.db.(*bolt.DB)
	if !ok || s.closed {
		return zero, ErrClosed
	}
	if err := f.CheckPath(); err != nil {
		return zero, err
	}
	state, secrets, err := unlock(db, pass)
	if err != nil {
		return zero, err
	}
	if state.storeID != f.state.storeID || state.identity != s.key.Identity() ||
		secrets.image != s.image {
		secrets.discard()
		return zero, ErrChanged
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
	return f.owner(newStore(db, secrets), nil)
}
