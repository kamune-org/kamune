//go:build darwin || linux || windows

package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func TestLegacyOpenRefusesV3(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("synthetic password")
	id, err := createV3Store(path, pass)
	a.NoError(err)
	leaf := testV3File(path)
	check := func() {
		t.Helper()
		before, err := os.ReadFile(leaf)
		a.NoError(err)
		mode, err := os.Stat(leaf)
		a.NoError(err)
		for _, p := range []string{path, leaf} {
			db, err := NewBoltDB(p, pass)
			a.Nil(db)
			a.ErrorIs(err, ErrUnsupportedFormat)
		}
		after, err := os.ReadFile(leaf)
		a.NoError(err)
		a.Equal(before, after)
		now, err := os.Stat(leaf)
		a.NoError(err)
		a.Equal(mode.Mode(), now.Mode())
	}
	check()
	s, err := reopenV3(path, pass)
	a.NoError(err)
	a.Equal(id, s.key.Identity())
	a.NoError(s.Close())

	// A reserved bucket alone is enough to refuse initialization.
	db, err := bolt.Open(leaf, 0600, nil)
	a.NoError(err)
	a.NoError(db.Update(func(tx *bolt.Tx) error {
		a.NoError(tx.DeleteBucket([]byte(v3Bucket)))
		_, err := tx.CreateBucket([]byte(v3Bucket))
		return err
	}))
	a.NoError(db.Close())
	if runtime.GOOS != "windows" {
		a.NoError(os.Chmod(leaf, 0644))
	}
	check()
}

func TestLegacyOpenChecksSelectedFile(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	a.NoError(os.WriteFile(path, nil, 0600))
	file, err := os.Open(path)
	a.NoError(err)
	info, err := file.Stat()
	a.NoError(file.Close())
	a.NoError(err)
	a.NoError(os.Rename(path, path+".old"))
	a.NoError(os.WriteFile(path, nil, 0600))
	_, err = sameLegacyFile(path, info)
	a.ErrorIs(err, ErrUnsupportedFormat)
	info, err = os.Stat(path)
	a.NoError(err)
	a.NoError(os.WriteFile(path, []byte("changed"), 0600))
	_, err = sameLegacyFile(path, info)
	a.ErrorIs(err, ErrUnsupportedFormat)
}
