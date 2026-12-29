package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/kamune-org/kamune/internal/legacytest"
)

func TestDarwinPrivateDirectory(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	_, err := createStore(path, pass)
	a.NoError(err)
	info, err := os.Stat(path)
	a.NoError(err)
	a.True(info.IsDir())
	a.Equal(os.FileMode(0700), info.Mode().Perm())
}

// Reading a store may update atime. Creation and modification
// times, link count and identity must survive a reopen without writes.
func metadata(t *testing.T, path string) unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	a := require.New(t)
	a.NoError(unix.Lstat(path, &st))
	st.Atim = unix.Timespec{}
	return st
}

func checkExitMetadata(t *testing.T, path string) func(bool) {
	t.Helper()
	a := require.New(t)
	dir := metadata(t, path)
	file := metadata(t, testFile(path))
	a.EqualValues(1, file.Nlink)
	return func(writer bool) {
		t.Helper()
		a.Equal(dir, metadata(t, path))
		now := metadata(t, testFile(path))
		// Unmapping Bolt's shared mapping on a validated writable
		// descriptor can update ctime even without a transaction.
		if writer {
			now.Ctim = file.Ctim
		}
		a.Equal(file, now)
		entries, err := os.ReadDir(path)
		a.NoError(err)
		a.Len(entries, 1)
		a.Equal(storeLeaf, entries[0].Name())
	}
}

func TestDarwinDirectoryLock(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	_, err := createStore(path, pass)
	a.NoError(err)
	probe, err := os.Open(path)
	a.NoError(err)
	defer func() { a.NoError(probe.Close()) }()
	checkLock := func(available bool) {
		t.Helper()
		locked, err := tryLockFile(probe)
		a.NoError(err)
		a.Equal(available, locked)
		if locked {
			a.NoError(unlockFile(probe))
		}
	}
	loc, err := pinLocation(path, false)
	a.NoError(err)
	checkLock(false)
	a.NoError(loc.close())
	checkLock(true)

	_, err = reopen(path, []byte("wrong"))
	a.ErrorIs(err, ErrWrongPassphrase)
	checkLock(true)
	c, err := prepare(path, pass, func(l *storeLocation, f *os.File) (*os.File, error) {
		checkLock(false)
		return promoteFile(l, f)
	})
	a.NoError(err)
	checkLock(false)
	db, err := c.finish(pass, time.Second)
	a.NoError(err)
	checkLock(true)
	a.NoError(db.Close())
}

func TestDarwinDirectorySwap(t *testing.T) {
	for _, stage := range []string{"validated", "promoted"} {
		for _, kind := range []string{"symlink", "clone", "missing"} {
			t.Run(stage+"/"+kind, func(t *testing.T) {
				a := require.New(t)
				dir := t.TempDir()
				path := filepath.Join(dir, "db")
				saved := filepath.Join(dir, "saved")
				pass := []byte("test")
				_, err := createStore(path, pass)
				a.NoError(err)
				data, err := os.ReadFile(testFile(path))
				a.NoError(err)
				var check func(bool)
				swap := func() {
					a.NoError(os.Rename(path, saved))
					switch kind {
					case "symlink":
						// Even a symlink to the very same directory is stale.
						a.NoError(os.Symlink(saved, path))
					case "clone":
						a.NoError(os.WriteFile(newFixture(t, path), data, 0600))
						check = checkExitMetadata(t, path)
					}
				}
				c, err := prepare(path, pass, func(l *storeLocation, f *os.File) (*os.File, error) {
					if stage == "validated" {
						swap()
					}
					return promoteFile(l, f)
				})
				if stage == "promoted" {
					a.NoError(err)
					swap()
					db, finishErr := c.finish(pass, time.Second)
					a.ErrorIs(finishErr, ErrChanged)
					a.Nil(db)
				} else {
					a.ErrorIs(err, ErrChanged)
					a.Nil(c)
				}
				if check != nil {
					check(false)
				}
				db, err := reopen(saved, pass)
				a.NoError(err)
				a.NoError(db.Close())
			})
		}
	}
}

func TestDarwinRejectsUnsafeLocations(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	a.NoError(os.Chmod(dir, 0777))
	_, err := createStore(path, pass)
	a.ErrorIs(err, ErrSameFileReopen)
	_, err = os.Stat(path)
	a.ErrorIs(err, os.ErrNotExist)
	a.NoError(os.Chmod(dir, 0700))
	_, err = createStore(path, pass)
	a.NoError(err)
	for _, suffix := range []string{"/", "/.", "/.."} {
		assertNoPromotion(t, path+suffix, pass)
	}
	a.NoError(os.Chmod(path, 0755))
	assertNoPromotion(t, path, pass)
	a.NoError(os.Chmod(path, 0700))
	for _, name := range []string{path, testFile(path)} {
		c, err := prepare(path, pass, promoteFile)
		a.NoError(err)
		info, err := os.Stat(name)
		a.NoError(err)
		a.NoError(os.Chmod(name, info.Mode().Perm()|0044))
		db, err := c.finish(pass, time.Second)
		a.Error(err)
		a.Nil(db)
		a.NoError(os.Chmod(name, info.Mode().Perm()))
	}
}

func TestDarwinInterruptedDirectory(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	a.NoError(os.Mkdir(path, 0700))
	before := metadata(t, path)
	assertNoPromotion(t, path, pass)
	_, err := createStore(path, pass)
	a.ErrorIs(err, os.ErrExist)
	a.Equal(before, metadata(t, path))
	entries, err := os.ReadDir(path)
	a.NoError(err)
	a.Empty(entries)
}

func TestDarwinForeignMetadata(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	_, err := createStore(path, pass)
	a.NoError(err)
	legacy := filepath.Join(dir, "legacy")
	legacytest.WithoutPassphrase(t, legacy)
	before := metadata(t, legacy)
	assertNoPromotion(t, legacy, pass)
	a.Equal(before, metadata(t, legacy))
	file := testFile(path)
	saved := filepath.Join(dir, "original")
	var check func(bool)
	c, err := prepare(path, pass, func(l *storeLocation, f *os.File) (*os.File, error) {
		a.NoError(os.Rename(file, saved))
		a.NoError(os.Rename(legacy, file))
		check = checkExitMetadata(t, path)
		return promoteFile(l, f)
	})
	a.ErrorIs(err, ErrChanged)
	a.Nil(c)
	a.NotNil(check)
	check(false)
	assertNoPromotion(t, path, pass)
	check(false)
}
