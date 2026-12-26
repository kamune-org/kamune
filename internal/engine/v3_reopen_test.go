//go:build darwin || linux || windows

package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func TestV3WritableReopen(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	id, err := createV3Store(path, pass)
	a.NoError(err)
	before, err := os.Stat(testV3File(path))
	a.NoError(err)
	db, err := reopenV3(path, pass)
	a.NoError(err)
	a.False(db.IsReadOnly())
	var committed int
	a.NoError(db.Update(func(tx *bolt.Tx) error {
		committed = tx.ID()
		b := tx.Bucket([]byte(v3Bucket))
		key := []byte("identity")
		return b.Put(key, bytes.Clone(b.Get(key)))
	}))
	a.NoError(db.Close())
	after, err := os.Stat(testV3File(path))
	a.NoError(err)
	a.True(os.SameFile(before, after))
	a.Equal(before.Mode(), after.Mode())
	db, err = reopenV3(path, pass)
	a.NoError(err)
	a.NoError(db.View(func(tx *bolt.Tx) error {
		a.Equal(committed, tx.ID())
		return nil
	}))
	a.NoError(db.Close())
	got, err := readV3Store(path, pass)
	a.NoError(err)
	a.Equal(id, got)
}

func TestV3NoPromotionBeforeValidation(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
	a.NoError(err)
	data, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	assertNoV3Promotion(t, path, nil)
	assertNoV3Promotion(t, path, []byte("incorrect"))
	after, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	a.Equal(data, after)
	missing := filepath.Join(dir, "missing")
	assertNoV3Promotion(t, missing, pass)
	_, err = os.Stat(missing)
	a.ErrorIs(err, os.ErrNotExist)
	assertNoV3Promotion(t, dir, pass)
	a.NoError(os.Truncate(testV3File(path), v3BootstrapLimit+1))
	assertNoV3Promotion(t, path, pass)
}

func TestV3ReopenRefusesExistingAliases(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
	a.NoError(err)
	alias := filepath.Join(dir, "alias")
	linked := newV3Fixture(t, alias)
	a.NoError(os.Link(testV3File(path), linked))
	for _, p := range []string{alias, path} {
		db, err := reopenV3(p, pass)
		a.ErrorIs(err, ErrV3Reopen)
		a.Nil(db)
	}
	a.NoError(os.Remove(linked))
	db, err := reopenV3(path, pass)
	a.NoError(err)
	a.NoError(db.Close())
}

func BenchmarkV3WritableReopen(b *testing.B) {
	path := filepath.Join(b.TempDir(), "db")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		db, err := reopenV3(path, pass)
		if err != nil {
			b.Fatal(err)
		}
		if err := db.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
