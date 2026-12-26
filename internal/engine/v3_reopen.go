package engine

import (
	"crypto/sha512"
	"errors"
	"io"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

// This bound applies only to the seven-field bootstrap prototype.
const v3BootstrapLimit = 1 << 20

var (
	ErrV3Changed = errors.New("v3 store changed during reopen")
	ErrV3Reopen  = errors.New("same-file writable reopen unavailable")
)

type v3State struct {
	identity attest.PublicIdentity
	storeID  [32]byte
}

// Only the final, validated writer may keep a signing credential.
type v3Store struct {
	db  *bolt.DB
	key peercred.Key
}

func (s *v3Store) Close() error {
	s.key.Close()
	return s.db.Close()
}

func inspectV3(db *bolt.DB, pass []byte) (v3State, error) {
	state, key, err := unlockV3(db, pass)
	key.Close()
	return state, err
}

func unlockV3(db *bolt.DB, pass []byte) (v3State, peercred.Key, error) {
	var state v3State
	var key peercred.Key
	err := db.View(func(tx *bolt.Tx) error {
		var err error
		key, err = validateV3(tx, pass)
		if err != nil {
			return err
		}
		state.identity = key.Identity()
		copy(state.storeID[:], tx.Bucket([]byte(v3Bucket)).Get([]byte("id")))
		return nil
	})
	if err != nil {
		key.Close()
		return v3State{}, peercred.Key{}, err
	}
	return state, key, nil
}

// A candidate owns a descriptor for the validated file. The caller must
// finish the handoff or close it. Never reopen the user's path for writing.
type v3Candidate struct {
	loc   *v3Location
	file  *os.File
	info  os.FileInfo
	state v3State
	sum   [32]byte
}

// reopenV3 is private to the engine prototype. Replacements, compaction
// and client entry points still require the coordinated RFC006 §10.4 gate.
func reopenV3(path string, pass []byte) (*v3Store, error) {
	c, err := prepareV3(path, pass, promoteV3)
	if err != nil {
		return nil, err
	}
	return c.finish(pass, 5*time.Second)
}

type v3Promoter func(*v3Location, *os.File) (*os.File, error)

// Hold Bolt's read lock through validation, snapshot and acquisition of
// a distinct writable descriptor. Only the platform code can promote it.
func prepareV3(
	path string, pass []byte, promote v3Promoter,
) (*v3Candidate, error) {
	if len(pass) == 0 {
		return nil, ErrV3Passphrase
	}
	loc, err := pinV3(path, false)
	if err != nil {
		return nil, err
	}
	f, err := loc.open(false)
	if err != nil {
		return nil, errors.Join(err, loc.close())
	}
	db, err := openV3Reader(f)
	if err != nil {
		return nil, errors.Join(err, loc.close())
	}
	c, err := loc.stage(db, f, pass, promote)
	if err = errors.Join(err, db.Close()); err != nil {
		if c != nil {
			err = errors.Join(err, c.file.Close())
		}
		return nil, errors.Join(err, loc.close())
	}
	return c, nil
}

func (loc *v3Location) stage(
	db *bolt.DB, f *os.File, pass []byte,
	promote v3Promoter,
) (*v3Candidate, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() <= 0 || info.Size() > v3BootstrapLimit {
		return nil, ErrV3Format
	}
	state, err := inspectV3(db, pass)
	if err != nil {
		return nil, err
	}
	if err := loc.check(info); err != nil {
		return nil, err
	}
	sum, err := snapshotV3(f, info)
	if err != nil {
		return nil, err
	}
	w, err := promote(loc, f)
	if err != nil {
		return nil, err
	}
	got, err := w.Stat()
	if err != nil || !os.SameFile(info, got) {
		return nil, errors.Join(ErrV3Changed, err, w.Close())
	}
	return &v3Candidate{loc: loc, file: w, info: info, state: state, sum: sum}, nil
}

// Path checks detect stale opens. They never authorize a writable open.
func checkV3Path(path string, info os.FileInfo) error {
	now, err := os.Lstat(path)
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(info, now) {
		return errors.Join(ErrV3Changed, err)
	}
	return nil
}

// Cover even the free pages. A replacement with identical bytes still
// fails the separate file identity checks.
func snapshotV3(f *os.File, info os.FileInfo) ([32]byte, error) {
	var sum [32]byte
	now, err := f.Stat()
	if err != nil || !os.SameFile(info, now) || now.Size() != info.Size() {
		return sum, errors.Join(ErrV3Changed, err)
	}
	h := sha512.New512_256()
	r := io.NewSectionReader(f, 0, info.Size())
	if _, err := io.CopyN(h, r, info.Size()); err != nil {
		return sum, errors.Join(ErrV3Changed, err)
	}
	h.Sum(sum[:0])
	return sum, nil
}

// finish consumes the candidate. The shared-to-exclusive transition
// isn't atomic. Detect changes under exclusion before Bolt can initialize,
// resize, or write a freelist, then verify identity again under Bolt.
func (c *v3Candidate) finish(
	pass []byte, wait time.Duration,
) (*v3Store, error) {
	store, err := c.openWriter(pass, wait)
	if closeErr := c.loc.close(); closeErr != nil {
		if store != nil {
			err = errors.Join(err, store.Close())
		}
		return nil, errors.Join(err, closeErr)
	}
	return store, err
}

func (c *v3Candidate) openWriter(
	pass []byte, wait time.Duration,
) (*v3Store, error) {
	f := c.file
	if err := excludeV3Writers(f, wait); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	sum, err := snapshotV3(f, c.info)
	if err != nil || sum != c.sum {
		return nil, errors.Join(ErrV3Changed, err, f.Close())
	}
	if err := c.loc.check(c.info); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	db, err := bolt.Open(f.Name(), 0, &bolt.Options{
		Timeout: wait,
		MaxSize: v3BootstrapLimit,
		OpenFile: func(string, int, os.FileMode) (*os.File, error) {
			return f, nil
		},
	})
	if err != nil {
		return nil, err // Bolt owns f even on failure.
	}
	got, key, err := unlockV3(db, pass)
	store := &v3Store{db: db, key: key}
	if err != nil || got != c.state {
		return nil, errors.Join(ErrV3Changed, err, store.Close())
	}
	if err := c.loc.check(c.info); err != nil {
		return nil, errors.Join(err, store.Close())
	}
	return store, nil
}
