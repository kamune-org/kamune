package engine

import (
	"crypto/sha512"
	"errors"
	"io"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/pkg/attest"
)

// Full peer and service tables reached 2 MiB with 64 KiB pages.
// Allow room for Bolt's contiguous allocations and terminal updates.
// Keep the same power-of-two limit on snapshots and writable growth.
const bootstrapLimit = 4 << 20

var (
	ErrChanged        = errors.New("v3 store changed during reopen")
	ErrSameFileReopen = errors.New("same-file writable reopen unavailable")
)

type storeState struct {
	identity attest.PublicIdentity
	storeID  [32]byte
}

func inspect(db *bolt.DB, pass []byte) (storeState, error) {
	state, secrets, err := unlock(db, pass)
	secrets.discard()
	return state, err
}

func unlock(db *bolt.DB, pass []byte) (storeState, storeSecrets, error) {
	var state storeState
	var secrets storeSecrets
	err := db.View(func(tx *bolt.Tx) error {
		var err error
		secrets, err = validate(tx, pass)
		if err != nil {
			return err
		}
		state.identity = secrets.key.Identity()
		copy(state.storeID[:], tx.Bucket([]byte(storeBucket)).Get([]byte("id")))
		return nil
	})
	if err != nil {
		secrets.discard()
		return storeState{}, storeSecrets{}, err
	}
	return state, secrets, nil
}

// Bind an explicit selection across a prompt or the handoff from
// exclusive creation. Before unlock the ID is only a keychain hint.
type fileBinding struct {
	info  os.FileInfo
	state storeState
	image [32]byte
}

func (b *fileBinding) capture(bucket *bolt.Bucket) {
	copy(b.state.storeID[:], bucket.Get([]byte("id")))
	b.image = storeImage(bucket)
}

func (b *fileBinding) matches(
	info os.FileInfo, state storeState, image [32]byte,
) bool {
	return b == nil || os.SameFile(info, b.info) &&
		b.state.storeID == state.storeID && b.image == image &&
		(b.state.identity == (attest.PublicIdentity{}) ||
			b.state.identity == state.identity)
}

// A candidate owns a descriptor for the validated file. The caller must
// finish the handoff or close it. Never reopen the user's path for writing.
type storeCandidate struct {
	loc   *storeLocation
	file  *os.File
	info  os.FileInfo
	state storeState
	sum   [32]byte
}

// reopen is private to the engine prototype. Replacements, compaction
// and client entry points still require the coordinated RFC006 §10.4 gate.
func reopen(path string, pass []byte) (*profileStore, error) {
	c, err := prepare(path, pass, promoteFile)
	if err != nil {
		return nil, err
	}
	return c.finish(pass, 5*time.Second)
}

type promoter func(*storeLocation, *os.File) (*os.File, error)

// Hold Bolt's read lock through validation, snapshot and acquisition of
// a distinct writable descriptor. Only the platform code can promote it.
func prepare(
	path string, pass []byte, promote promoter,
) (*storeCandidate, error) {
	return prepareBound(path, pass, promote, nil)
}

func prepareBound(
	path string, pass []byte, promote promoter, bound *fileBinding,
) (*storeCandidate, error) {
	if len(pass) == 0 {
		return nil, ErrPassphrase
	}
	loc, err := pinLocation(path, false)
	if err != nil {
		return nil, err
	}
	f, err := loc.open(false)
	if err != nil {
		return nil, errors.Join(err, loc.close())
	}
	db, err := openReader(f)
	if err != nil {
		return nil, errors.Join(err, loc.close())
	}
	c, err := loc.stage(db, f, pass, promote, bound)
	if err = errors.Join(err, db.Close()); err != nil {
		if c != nil {
			err = errors.Join(err, c.file.Close())
		}
		return nil, errors.Join(err, loc.close())
	}
	return c, nil
}

func (loc *storeLocation) stage(
	db *bolt.DB, f *os.File, pass []byte,
	promote promoter, bound *fileBinding,
) (*storeCandidate, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() <= 0 || info.Size() > bootstrapLimit {
		return nil, ErrFormat
	}
	state, secrets, err := unlock(db, pass)
	image := secrets.image
	secrets.discard()
	if err != nil {
		return nil, err
	}
	if !bound.matches(info, state, image) {
		return nil, ErrChanged
	}
	if err := loc.check(info); err != nil {
		return nil, err
	}
	sum, err := snapshotFile(f, info)
	if err != nil {
		return nil, err
	}
	w, err := promote(loc, f)
	if err != nil {
		return nil, err
	}
	got, err := w.Stat()
	if err != nil || !os.SameFile(info, got) {
		return nil, errors.Join(ErrChanged, err, w.Close())
	}
	return &storeCandidate{
		loc: loc, file: w, info: info, state: state, sum: sum,
	}, nil
}

// Path checks detect stale opens. They never authorize a writable open.
func checkPath(path string, info os.FileInfo) error {
	now, err := os.Lstat(path)
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(info, now) {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

// Cover even the free pages. A replacement with identical bytes still
// fails the separate file identity checks.
func snapshotFile(f *os.File, info os.FileInfo) ([32]byte, error) {
	var sum [32]byte
	now, err := f.Stat()
	if err != nil || !os.SameFile(info, now) || now.Size() != info.Size() {
		return sum, errors.Join(ErrChanged, err)
	}
	h := sha512.New512_256()
	r := io.NewSectionReader(f, 0, info.Size())
	if _, err := io.CopyN(h, r, info.Size()); err != nil {
		return sum, errors.Join(ErrChanged, err)
	}
	h.Sum(sum[:0])
	return sum, nil
}

// finish consumes the candidate. The shared-to-exclusive transition
// isn't atomic. Detect changes under exclusion before Bolt can initialize,
// resize, or write a freelist, then verify identity again under Bolt.
func (c *storeCandidate) finish(
	pass []byte, wait time.Duration,
) (*profileStore, error) {
	store, err := c.openWriter(pass, wait)
	if closeErr := c.loc.close(); closeErr != nil {
		if store != nil {
			err = errors.Join(err, store.Close())
		}
		return nil, errors.Join(err, closeErr)
	}
	return store, err
}

func (c *storeCandidate) openWriter(
	pass []byte, wait time.Duration,
) (*profileStore, error) {
	f := c.file
	if err := excludeWriters(f, wait); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	sum, err := snapshotFile(f, c.info)
	if err != nil || sum != c.sum {
		return nil, errors.Join(ErrChanged, err, f.Close())
	}
	if err := c.loc.check(c.info); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	db, err := bolt.Open(f.Name(), 0, &bolt.Options{
		Timeout: wait,
		MaxSize: bootstrapLimit,
		OpenFile: func(string, int, os.FileMode) (*os.File, error) {
			return f, nil
		},
	})
	if err != nil {
		return nil, err // Bolt owns f even on failure.
	}
	got, secrets, err := unlock(db, pass)
	if err != nil || got != c.state {
		secrets.discard()
		return nil, errors.Join(ErrChanged, err, db.Close())
	}
	if err := c.loc.check(c.info); err != nil {
		secrets.discard()
		return nil, errors.Join(err, db.Close())
	}
	return newStore(db, secrets), nil
}
