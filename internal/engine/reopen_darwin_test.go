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

func TestV3DarwinPrivateDirectory(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
	a.NoError(err)
	info, err := os.Stat(path)
	a.NoError(err)
	a.True(info.IsDir())
	a.Equal(os.FileMode(0700), info.Mode().Perm())
}

// Reading a store may update atime. Creation and modification
// times, link count and identity must survive a reopen without writes.
func v3Metadata(t *testing.T, path string) unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	a := require.New(t)
	a.NoError(unix.Lstat(path, &st))
	st.Atim = unix.Timespec{}
	return st
}

func checkV3ExitMetadata(t *testing.T, path string) func(bool) {
	t.Helper()
	a := require.New(t)
	dir := v3Metadata(t, path)
	file := v3Metadata(t, testV3File(path))
	a.EqualValues(1, file.Nlink)
	return func(writer bool) {
		t.Helper()
		a.Equal(dir, v3Metadata(t, path))
		now := v3Metadata(t, testV3File(path))
		// Unmapping Bolt's shared mapping on a validated writable
		// descriptor can update ctime even without a transaction.
		if writer {
			now.Ctim = file.Ctim
		}
		a.Equal(file, now)
		entries, err := os.ReadDir(path)
		a.NoError(err)
		a.Len(entries, 1)
		a.Equal(v3Leaf, entries[0].Name())
	}
}

func TestV3DarwinDirectoryLock(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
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
	loc, err := pinV3(path, false)
	a.NoError(err)
	checkLock(false)
	a.NoError(loc.close())
	checkLock(true)

	_, err = reopenV3(path, []byte("wrong"))
	a.ErrorIs(err, ErrWrongPassphrase)
	checkLock(true)
	c, err := prepareV3(path, pass, func(l *v3Location, f *os.File) (*os.File, error) {
		checkLock(false)
		return promoteV3(l, f)
	})
	a.NoError(err)
	checkLock(false)
	db, err := c.finish(pass, time.Second)
	a.NoError(err)
	checkLock(true)
	a.NoError(db.Close())
}

func TestV3DarwinDirectorySwap(t *testing.T) {
	for _, stage := range []string{"validated", "promoted"} {
		for _, kind := range []string{"symlink", "clone", "missing"} {
			t.Run(stage+"/"+kind, func(t *testing.T) {
				a := require.New(t)
				dir := t.TempDir()
				path := filepath.Join(dir, "db")
				saved := filepath.Join(dir, "saved")
				pass := []byte("test")
				_, err := createV3Store(path, pass)
				a.NoError(err)
				data, err := os.ReadFile(testV3File(path))
				a.NoError(err)
				var check func(bool)
				swap := func() {
					a.NoError(os.Rename(path, saved))
					switch kind {
					case "symlink":
						// Even a symlink to the very same directory is stale.
						a.NoError(os.Symlink(saved, path))
					case "clone":
						a.NoError(os.WriteFile(newV3Fixture(t, path), data, 0600))
						check = checkV3ExitMetadata(t, path)
					}
				}
				c, err := prepareV3(path, pass, func(l *v3Location, f *os.File) (*os.File, error) {
					if stage == "validated" {
						swap()
					}
					return promoteV3(l, f)
				})
				if stage == "promoted" {
					a.NoError(err)
					swap()
					db, finishErr := c.finish(pass, time.Second)
					a.ErrorIs(finishErr, ErrV3Changed)
					a.Nil(db)
				} else {
					a.ErrorIs(err, ErrV3Changed)
					a.Nil(c)
				}
				if check != nil {
					check(false)
				}
				db, err := reopenV3(saved, pass)
				a.NoError(err)
				a.NoError(db.Close())
			})
		}
	}
}

func TestV3DarwinRejectsUnsafeLocations(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	a.NoError(os.Chmod(dir, 0777))
	_, err := createV3Store(path, pass)
	a.ErrorIs(err, ErrV3Reopen)
	_, err = os.Stat(path)
	a.ErrorIs(err, os.ErrNotExist)
	a.NoError(os.Chmod(dir, 0700))
	_, err = createV3Store(path, pass)
	a.NoError(err)
	for _, suffix := range []string{"/", "/.", "/.."} {
		assertNoV3Promotion(t, path+suffix, pass)
	}
	a.NoError(os.Chmod(path, 0755))
	assertNoV3Promotion(t, path, pass)
	a.NoError(os.Chmod(path, 0700))
	for _, name := range []string{path, testV3File(path)} {
		c, err := prepareV3(path, pass, promoteV3)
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

func TestV3DarwinInterruptedDirectory(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	a.NoError(os.Mkdir(path, 0700))
	before := v3Metadata(t, path)
	assertNoV3Promotion(t, path, pass)
	_, err := createV3Store(path, pass)
	a.ErrorIs(err, os.ErrExist)
	a.Equal(before, v3Metadata(t, path))
	entries, err := os.ReadDir(path)
	a.NoError(err)
	a.Empty(entries)
}

func TestV3DarwinForeignMetadata(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
	a.NoError(err)
	legacy := filepath.Join(dir, "legacy")
	legacytest.WithoutPassphrase(t, legacy)
	before := v3Metadata(t, legacy)
	assertNoV3Promotion(t, legacy, pass)
	a.Equal(before, v3Metadata(t, legacy))
	file := testV3File(path)
	saved := filepath.Join(dir, "original")
	var check func(bool)
	c, err := prepareV3(path, pass, func(l *v3Location, f *os.File) (*os.File, error) {
		a.NoError(os.Rename(file, saved))
		a.NoError(os.Rename(legacy, file))
		check = checkV3ExitMetadata(t, path)
		return promoteV3(l, f)
	})
	a.ErrorIs(err, ErrV3Changed)
	a.Nil(c)
	a.NotNil(check)
	check(false)
	assertNoV3Promotion(t, path, pass)
	check(false)
}
