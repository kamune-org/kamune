package engine

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/legacytest"
	"github.com/kamune-org/kamune/pkg/attest"
)

// These helpers only address on-disk test fixtures. The engine always
// receives the public store path.
func testV3File(path string) string {
	if runtime.GOOS == "darwin" {
		return filepath.Join(path, "store.bolt")
	}
	return path
}

func newV3Fixture(t *testing.T, path string) string {
	t.Helper()
	if runtime.GOOS == "darwin" {
		require.New(t).NoError(os.Mkdir(path, 0700))
	}
	return testV3File(path)
}

func TestV3ExclusiveCreation(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "store")
	pass := []byte("only a test passphrase")
	_, err := readV3Store(path, pass)
	a.ErrorIs(err, os.ErrNotExist)
	_, err = createV3Store(path, nil)
	a.ErrorIs(err, ErrV3Passphrase)
	_, err = os.Stat(path)
	a.ErrorIs(err, os.ErrNotExist)

	type result struct {
		id  attest.PublicIdentity
		err error
	}
	const n = 8
	start := make(chan struct{})
	done := make(chan result, n)
	for range n {
		go func() {
			<-start
			id, err := createV3Store(path, pass)
			done <- result{id, err}
		}()
	}
	close(start)
	var winner attest.PublicIdentity
	for range n {
		got := <-done
		if got.err == nil {
			a.Zero(winner)
			winner = got.id
			continue
		}
		a.ErrorIs(got.err, os.ErrExist)
		a.Zero(got.id)
	}
	a.NotZero(winner)
	before, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	wire, err := winner.MarshalBinary()
	a.NoError(err)
	a.False(bytes.Contains(before, wire))
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		a.NoError(err)
		a.Zero(info.Mode().Perm() & 0077)
	}
	_, err = readV3Store(path, []byte("wrong"))
	a.ErrorIs(err, ErrWrongPassphrase)
	_, err = readV3Store(path, nil)
	a.ErrorIs(err, ErrV3Passphrase)
	reopened, err := readV3Store(path, pass)
	a.NoError(err)
	a.Equal(winner, reopened)
	after, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	a.Equal(before, after)
}

func TestV3ReadUsesOriginalHandle(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "store")
	pass := []byte("test")
	id, err := createV3Store(path, pass)
	a.NoError(err)
	f, err := os.Open(testV3File(path))
	a.NoError(err)
	// A change to the name after open cannot change which bytes we validate.
	if runtime.GOOS != "windows" {
		a.NoError(os.Rename(testV3File(path), filepath.Join(dir, "original")))
		a.NoError(os.WriteFile(testV3File(path), []byte("replacement"), 0600))
	}
	got, err := readV3File(f, pass)
	a.NoError(err)
	a.Equal(id, got)
	if runtime.GOOS != "windows" {
		b, err := os.ReadFile(testV3File(path))
		a.NoError(err)
		a.Equal("replacement", string(b))
	}
}

// Failures must leave even a group-readable database and its directory
// unchanged. In particular, don't run the v2 chmod or lock-file cleanup.
func checkV3Refusal(t *testing.T, path string, pass []byte, want error) {
	t.Helper()
	a := require.New(t)
	file := path
	entry, err := os.Stat(path)
	a.NoError(err)
	if entry.IsDir() {
		file = testV3File(path)
	}
	a.NoError(os.Chmod(file, 0644))
	before, err := os.ReadFile(file)
	a.NoError(err)
	info, err := os.Stat(file)
	a.NoError(err)
	files, err := os.ReadDir(filepath.Dir(file))
	a.NoError(err)
	id, err := readV3Store(path, pass)
	a.Error(err)
	if want != nil {
		a.ErrorIs(err, want)
	}
	a.Zero(id)
	assertNoV3Promotion(t, path, pass)
	id, err = createV3Store(path, pass)
	a.ErrorIs(err, os.ErrExist)
	a.Zero(id)
	after, err := os.ReadFile(file)
	a.NoError(err)
	a.Equal(before, after)
	end, err := os.Stat(file)
	a.NoError(err)
	a.True(os.SameFile(info, end))
	a.Equal(info.Mode(), end.Mode())
	a.Equal(info.ModTime(), end.ModTime())
	remaining, err := os.ReadDir(filepath.Dir(file))
	a.NoError(err)
	a.Len(remaining, len(files))
	for i, file := range files {
		a.Equal(file.Name(), remaining[i].Name())
	}
}

func TestV3RejectForeignStores(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	pass := []byte("test")
	_, err := readV3Store(dir, pass)
	a.ErrorIs(err, ErrV3Format)
	for _, input := range []string{"", "not a database"} {
		path := filepath.Join(t.TempDir(), "bad")
		a.NoError(os.WriteFile(newV3Fixture(t, path), []byte(input), 0600))
		checkV3Refusal(t, path, pass, nil)
	}

	old := filepath.Join(dir, "old")
	legacytest.WithoutPassphrase(t, old)
	// Keep a recognizable v2 rewrite sibling present.
	a.NoError(os.WriteFile(old+".rewrite-12345", []byte("old copy"), 0600))
	checkV3Refusal(t, old, pass, ErrV3Format)
	// Exercise the actual v3 file location as well. On macOS the store
	// path itself is a private directory.
	wrapped := filepath.Join(dir, "wrapped")
	legacytest.WithPassphrase(t, newV3Fixture(t, wrapped))
	assertNoV3Promotion(t, wrapped, []byte("synthetic old password"))
	checkV3Refusal(t, wrapped, pass, ErrV3Format)
	t.Setenv("KAMUNE_DB_PATH", old)
	_, err = createV3Store(filepath.Join(dir, "fresh"), pass)
	a.NoError(err)
	checkV3Refusal(t, old, pass, ErrV3Format)
}

func TestV3InterruptedCreation(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "store")
	pass := []byte("test")
	db, err := bolt.Open(newV3Fixture(t, path), 0600, nil)
	a.NoError(err)
	abort := errors.New("abort before commit")
	err = db.Update(func(tx *bolt.Tx) error {
		if _, err := initializeV3(tx, pass); err != nil {
			return err
		}
		return abort
	})
	a.ErrorIs(err, abort)
	a.NoError(db.Close())
	checkV3Refusal(t, path, pass, ErrV3Format)
}

func TestV3RejectIncompleteOrInconsistentStore(t *testing.T) {
	a := require.New(t)
	source := filepath.Join(t.TempDir(), "store")
	pass := []byte("test")
	id, err := createV3Store(source, pass)
	a.NoError(err)
	wire, err := id.MarshalBinary()
	a.NoError(err)
	original, err := os.ReadFile(testV3File(source))
	a.NoError(err)
	mutate := func(name string, want error, fn func(*bolt.Bucket) error) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "copy")
			file := newV3Fixture(t, path)
			a.NoError(os.WriteFile(file, original, 0600))
			db, err := bolt.Open(file, 0600, nil)
			a.NoError(err)
			a.NoError(db.Update(func(tx *bolt.Tx) error {
				return fn(tx.Bucket([]byte(v3Bucket)))
			}))
			a.NoError(db.Close())
			checkV3Refusal(t, path, pass, want)
		})
	}

	for _, name := range []string{"format", "id", "salt", "wrapped", "identity", "ed25519", "mldsa65", "pins", "peers", "services", "client"} {
		key := []byte(name)
		mutate("missing "+name, ErrV3Format, func(b *bolt.Bucket) error {
			return b.Delete(key)
		})
		want := ErrV3Format
		if name == "client" {
			// One byte shorter is a legal length (e.g. a preference
			// changed from false to true). Authentication must reject it.
			want = ErrV3Client
		}
		mutate("truncated "+name, want, func(b *bolt.Bucket) error {
			return b.Put(key, b.Get(key)[1:])
		})
	}
	mutate("oversized client", ErrV3Format, func(b *bolt.Bucket) error {
		return b.Put([]byte("client"), make([]byte, v3ClientLimit+v3Overhead+1))
	})
	mutate("pre-history store", ErrV3Format, func(b *bolt.Bucket) error {
		return b.Put([]byte("format"), []byte{3, 1, 1, 4})
	})
	mutate("unknown schema", ErrV3Format, func(b *bolt.Bucket) error {
		return b.Put([]byte("format"), []byte{4, 1, 1})
	})
	mutate("previous seven-field prototype", ErrV3Format, func(b *bolt.Bucket) error {
		if err := b.Delete([]byte("services")); err != nil {
			return err
		}
		if err := b.Delete([]byte("peers")); err != nil {
			return err
		}
		if err := b.Delete([]byte("pins")); err != nil {
			return err
		}
		return b.Put([]byte("format"), []byte{3, 1, 1})
	})
	mutate("previous eight-field prototype", ErrV3Format, func(b *bolt.Bucket) error {
		if err := b.Delete([]byte("services")); err != nil {
			return err
		}
		if err := b.Delete([]byte("peers")); err != nil {
			return err
		}
		return b.Put([]byte("format"), []byte{3, 1, 1, 2})
	})
	mutate("previous nine-field prototype", ErrV3Format, func(b *bolt.Bucket) error {
		if err := b.Delete([]byte("services")); err != nil {
			return err
		}
		return b.Put([]byte("format"), []byte{3, 1, 1, 3})
	})
	mutate("previous marker with service table", ErrV3Format, func(b *bolt.Bucket) error {
		return b.Put([]byte("format"), []byte{3, 1, 1, 3})
	})
	mutate("nested service bucket", ErrV3Format, func(b *bolt.Bucket) error {
		if err := b.Delete([]byte("services")); err != nil {
			return err
		}
		_, err := b.CreateBucket([]byte("services"))
		return err
	})
	for _, n := range []int{46, 40 + 5 + 2010, 163854} {
		mutate("invalid service table size", ErrV3Format, func(b *bolt.Bucket) error {
			return b.Put([]byte("services"), make([]byte, n))
		})
	}
	mutate("nested peer bucket", ErrV3Format, func(b *bolt.Bucket) error {
		if err := b.Delete([]byte("peers")); err != nil {
			return err
		}
		_, err := b.CreateBucket([]byte("peers"))
		return err
	})
	for _, n := range []int{53, 52 + 2236, 52 + 257*188} {
		mutate("invalid peer table size", ErrV3Format, func(b *bolt.Bucket) error {
			return b.Put([]byte("peers"), make([]byte, n))
		})
	}
	mutate("old marker with table", ErrV3Format, func(b *bolt.Bucket) error {
		return b.Put([]byte("format"), []byte{3, 1, 1})
	})
	mutate("nested pin bucket", ErrV3Format, func(b *bolt.Bucket) error {
		if err := b.Delete([]byte("pins")); err != nil {
			return err
		}
		_, err := b.CreateBucket([]byte("pins"))
		return err
	})
	for _, n := range []int{42, 41 + v3EntrySize - 1, 41 + 33*v3EntrySize} {
		mutate("invalid table size", ErrV3Format, func(b *bolt.Bucket) error {
			return b.Put([]byte("pins"), make([]byte, n))
		})
	}
	mutate("extra field", ErrV3Format, func(b *bolt.Bucket) error {
		return b.Put([]byte("unknown"), []byte{1})
	})
	mutate("mixed root", ErrV3Format, func(b *bolt.Bucket) error {
		_, err := b.Tx().CreateBucket([]byte("kamune-store"))
		return err
	})
	mutate("substituted purpose", ErrV3Identity, func(b *bolt.Bucket) error {
		return b.Put([]byte("ed25519"), b.Get([]byte("mldsa65")))
	})
	for _, name := range []string{"identity", "ed25519", "mldsa65"} {
		mutate("invalid tag "+name, ErrV3Identity, func(b *bolt.Bucket) error {
			sealed := bytes.Clone(b.Get([]byte(name)))
			sealed[len(sealed)-1] ^= 1
			return b.Put([]byte(name), sealed)
		})
	}
	for _, name := range []string{"ed25519", "mldsa65"} {
		mutate("valid seal wrong "+name, ErrV3Identity, func(b *bolt.Bucket) error {
			h := v3Header{b.Get([]byte("id")), b.Get([]byte("salt"))}
			wrap, err := h.wrapCipher(pass)
			if err != nil {
				return err
			}
			secret, err := wrap.DecryptWithAD(b.Get([]byte("wrapped")), h.ad("wrapped", nil))
			if err != nil {
				return err
			}
			data, err := h.dataCipher(secret)
			if err != nil {
				return err
			}
			return b.Put([]byte(name), data.EncryptWithAD(randomBytes(32), h.ad(name, wire)))
		})
	}
}

func BenchmarkV3ReadStore(b *testing.B) {
	path := filepath.Join(b.TempDir(), "store")
	pass := []byte("test")
	id, err := createV3Store(path, pass)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		got, err := readV3Store(path, pass)
		if err != nil || got != id {
			b.Fatalf("read identity: %v", err)
		}
	}
}

func assertNoV3Promotion(t *testing.T, path string, pass []byte) {
	t.Helper()
	a := require.New(t)
	calls := 0
	c, err := prepareV3(path, pass, func(*v3Location, *os.File) (*os.File, error) {
		calls++
		return nil, ErrV3Reopen
	})
	a.Error(err)
	a.Nil(c)
	a.Zero(calls)
}
