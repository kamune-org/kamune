//go:build darwin || linux || windows

package engine

import (
	"bytes"
	"crypto/sha512"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peercred"
)

func TestV3WritableReopen(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	id, err := createV3Store(path, pass)
	a.NoError(err)
	before, err := os.Stat(testV3File(path))
	a.NoError(err)
	store, err := reopenV3(path, pass)
	a.NoError(err)
	a.False(store.db.IsReadOnly())
	var committed int
	a.NoError(store.db.Update(func(tx *bolt.Tx) error {
		committed = tx.ID()
		b := tx.Bucket([]byte(v3Bucket))
		key := []byte("identity")
		return b.Put(key, bytes.Clone(b.Get(key)))
	}))
	a.NoError(store.Close())
	after, err := os.Stat(testV3File(path))
	a.NoError(err)
	a.True(os.SameFile(before, after))
	a.Equal(before.Mode(), after.Mode())
	store, err = reopenV3(path, pass)
	a.NoError(err)
	a.NoError(store.db.View(func(tx *bolt.Tx) error {
		a.Equal(committed, tx.ID())
		return nil
	}))
	a.NoError(store.Close())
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

func TestV3SigningLifetime(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	id, err := createV3Store(path, pass)
	a.NoError(err)
	hash := sha512.Sum512([]byte("synthetic peer checkpoint"))
	store, err := reopenV3(path, pass)
	a.NoError(err)
	key := store.key
	a.Equal(id, key.Identity())
	first, err := key.SignResponder(hash)
	a.NoError(err)
	a.NoError(peercred.VerifyResponder(id, hash, first))
	a.NoError(store.Close())

	next, err := reopenV3(path, pass)
	a.NoError(err)
	defer func() { a.NoError(next.Close()) }()
	a.Equal(id, next.key.Identity())
	proof, err := next.key.SignInitiator(hash)
	a.NoError(err)
	a.NoError(peercred.VerifyInitiator(id, hash, proof))
	stale, err := key.SignInitiator(hash)
	a.ErrorIs(err, peercred.ErrClosed)
	a.Nil(stale)
}

func TestV3FailedHandoffWithholdsCredential(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	id, err := createV3Store(path, pass)
	a.NoError(err)
	other, err := createV3Store(filepath.Join(dir, "other"), pass)
	a.NoError(err)
	for _, failure := range []string{"passphrase", "store", "identity"} {
		t.Run(failure, func(t *testing.T) {
			a := require.New(t)
			c, err := prepareV3(path, pass, promoteV3)
			a.NoError(err)
			password := pass
			switch failure {
			case "passphrase":
				password = []byte("incorrect")
			case "store":
				c.state.storeID[0] ^= 1
			case "identity":
				c.state.identity = other
			}
			store, err := c.finish(password, time.Second)
			a.ErrorIs(err, ErrV3Changed)
			a.Nil(store)
		})
	}
	store, err := reopenV3(path, pass)
	a.NoError(err)
	a.Equal(id, store.key.Identity())
	a.NoError(store.Close())
}
