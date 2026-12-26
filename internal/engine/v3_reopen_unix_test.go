//go:build darwin || linux

package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
	"golang.org/x/sys/unix"
)

func TestV3ReopenPathReplacement(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	saved := filepath.Join(dir, "original")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
	a.NoError(err)
	original, err := os.ReadFile(path)
	a.NoError(err)
	info, err := os.Stat(path)
	a.NoError(err)
	for _, stage := range []string{"validated", "promoted"} {
		for _, replacement := range []string{"clone", "foreign", "symlink", "missing"} {
			t.Run(stage+"/"+replacement, func(t *testing.T) {
				a := require.New(t)
				swap := func() {
					a.NoError(os.Rename(path, saved))
					switch replacement {
					case "clone":
						a.NoError(os.WriteFile(path, original, 0600))
					case "foreign":
						a.NoError(os.WriteFile(path, []byte("unrelated"), 0600))
					case "symlink":
						a.NoError(os.Symlink(saved, path))
					}
				}
				c, err := prepareV3(path, pass, func(f *os.File) (*os.File, error) {
					if stage == "validated" {
						swap()
					}
					w, err := promoteV3(f)
					if err == nil {
						// The Linux descriptor may still open the original.
						got, statErr := w.Stat()
						a.NoError(statErr)
						a.True(os.SameFile(info, got))
					}
					return w, err
				})
				if stage == "promoted" {
					a.NoError(err)
					swap()
				}
				if err == nil {
					db, err := c.finish(pass, time.Second)
					a.ErrorIs(err, ErrV3Changed)
					a.Nil(db)
				} else {
					a.Nil(c)
					a.ErrorIs(err, ErrV3Changed)
				}
				switch replacement {
				case "missing":
					_, err := os.Lstat(path)
					a.ErrorIs(err, os.ErrNotExist)
				case "symlink":
					target, err := os.Readlink(path)
					a.NoError(err)
					a.Equal(saved, target)
				default:
					got, err := os.ReadFile(path)
					a.NoError(err)
					if replacement == "clone" {
						a.Equal(original, got)
					} else {
						a.Equal("unrelated", string(got))
					}
				}
				a.NoError(os.Rename(saved, path))
				after, err := os.ReadFile(path)
				a.NoError(err)
				a.Equal(original, after)
			})
		}
	}
	db, err := reopenV3(path, pass)
	a.NoError(err)
	a.NoError(db.Close())
}

func TestV3ReopenLockGap(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
	a.NoError(err)
	original, err := os.ReadFile(path)
	a.NoError(err)
	for _, change := range []string{"empty", "same size", "oversized"} {
		t.Run(change, func(t *testing.T) {
			a := require.New(t)
			c, err := prepareV3(path, pass, promoteV3)
			a.NoError(err)
			// Simulate another writer winning the non-atomic lock handoff.
			switch change {
			case "empty":
				a.NoError(os.Truncate(path, 0))
			case "same size":
				changed := append([]byte(nil), original...)
				changed[len(changed)-1] ^= 1
				a.NoError(os.WriteFile(path, changed, 0600))
			case "oversized":
				a.NoError(os.Truncate(path, v3BootstrapLimit+1))
			}
			before, err := os.ReadFile(path)
			a.NoError(err)
			db, err := c.finish(pass, time.Second)
			a.ErrorIs(err, ErrV3Changed)
			a.Nil(db)
			after, err := os.ReadFile(path)
			a.NoError(err)
			a.Equal(before, after)
			a.NoError(os.WriteFile(path, original, 0600))
		})
	}
	db, err := reopenV3(path, pass)
	a.NoError(err)
	a.NoError(db.Close())
}

func TestV3ReopenLockOwnership(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
	a.NoError(err)
	reader, err := bolt.Open(path, 0, &bolt.Options{ReadOnly: true})
	a.NoError(err)
	c, err := prepareV3(path, pass, promoteV3)
	a.NoError(err)
	db, err := c.finish(pass, time.Millisecond)
	a.ErrorIs(err, berrors.ErrTimeout)
	a.Nil(db)
	a.NoError(reader.Close())

	db, err = reopenV3(path, pass)
	a.NoError(err)
	other, err := bolt.Open(path, 0, &bolt.Options{ReadOnly: true, Timeout: time.Millisecond})
	a.ErrorIs(err, berrors.ErrTimeout)
	a.Nil(other)
	a.NoError(db.Close())
	next, err := reopenV3(path, pass)
	a.NoError(err)
	a.NoError(next.Close())
}

func TestV3ReopenUnsafeLeaf(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	pass := []byte("test")
	fifo := filepath.Join(dir, "fifo")
	a.NoError(unix.Mkfifo(fifo, 0600))
	assertNoV3Promotion(t, fifo, pass)
	path := filepath.Join(dir, "db")
	_, err := createV3Store(path, pass)
	a.NoError(err)
	link := filepath.Join(dir, "symlink")
	a.NoError(os.Symlink(path, link))
	assertNoV3Promotion(t, link, pass)
	a.NoError(os.Chmod(path, 0644))
	db, err := reopenV3(path, pass)
	a.ErrorIs(err, ErrV3Reopen)
	a.Nil(db)
	info, err := os.Stat(path)
	a.NoError(err)
	a.Equal(os.FileMode(0644), info.Mode().Perm())
}
