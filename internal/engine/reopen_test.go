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

func TestWritableReopen(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	id, err := createStore(path, pass)
	a.NoError(err)
	before, err := os.Stat(testFile(path))
	a.NoError(err)
	store, err := reopen(path, pass)
	a.NoError(err)
	a.False(store.db.IsReadOnly())
	var committed int
	a.NoError(store.db.Update(func(tx *bolt.Tx) error {
		committed = tx.ID()
		b := tx.Bucket([]byte(storeBucket))
		key := []byte("identity")
		return b.Put(key, bytes.Clone(b.Get(key)))
	}))
	a.NoError(store.Close())
	after, err := os.Stat(testFile(path))
	a.NoError(err)
	a.True(os.SameFile(before, after))
	a.Equal(before.Mode(), after.Mode())
	store, err = reopen(path, pass)
	a.NoError(err)
	a.NoError(store.db.View(func(tx *bolt.Tx) error {
		a.Equal(committed, tx.ID())
		return nil
	}))
	a.NoError(store.Close())
	got, err := readStore(path, pass)
	a.NoError(err)
	a.Equal(id, got)
}

func TestNoPromotionBeforeValidation(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	_, err := createStore(path, pass)
	a.NoError(err)
	data, err := os.ReadFile(testFile(path))
	a.NoError(err)
	assertNoPromotion(t, path, nil)
	assertNoPromotion(t, path, []byte("incorrect"))
	after, err := os.ReadFile(testFile(path))
	a.NoError(err)
	a.Equal(data, after)
	missing := filepath.Join(dir, "missing")
	assertNoPromotion(t, missing, pass)
	_, err = os.Stat(missing)
	a.ErrorIs(err, os.ErrNotExist)
	assertNoPromotion(t, dir, pass)
	a.NoError(os.Truncate(testFile(path), bootstrapLimit+1))
	assertNoPromotion(t, path, pass)
}

func TestReopenRefusesExistingAliases(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	_, err := createStore(path, pass)
	a.NoError(err)
	alias := filepath.Join(dir, "alias")
	linked := newFixture(t, alias)
	a.NoError(os.Link(testFile(path), linked))
	for _, p := range []string{alias, path} {
		db, err := reopen(p, pass)
		a.ErrorIs(err, ErrSameFileReopen)
		a.Nil(db)
	}
	a.NoError(os.Remove(linked))
	db, err := reopen(path, pass)
	a.NoError(err)
	a.NoError(db.Close())
}

func BenchmarkWritableReopen(b *testing.B) {
	path := filepath.Join(b.TempDir(), "db")
	pass := []byte("test")
	_, err := createStore(path, pass)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		db, err := reopen(path, pass)
		if err != nil {
			b.Fatal(err)
		}
		if err := db.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSigningLifetime(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	id, err := createStore(path, pass)
	a.NoError(err)
	hash := sha512.Sum512([]byte("synthetic peer checkpoint"))
	store, err := reopen(path, pass)
	a.NoError(err)
	key := store.key
	a.Equal(id, key.Identity())
	first, err := key.SignResponder(hash)
	a.NoError(err)
	a.NoError(peercred.VerifyResponder(id, hash, first))
	a.NoError(store.Close())

	next, err := reopen(path, pass)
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

func TestFailedHandoffWithholdsCredential(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	pass := []byte("test")
	id, err := createStore(path, pass)
	a.NoError(err)
	other, err := createStore(filepath.Join(dir, "other"), pass)
	a.NoError(err)
	for _, failure := range []string{"passphrase", "store", "identity"} {
		t.Run(failure, func(t *testing.T) {
			a := require.New(t)
			c, err := prepare(path, pass, promoteFile)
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
			a.ErrorIs(err, ErrChanged)
			a.Nil(store)
		})
	}
	store, err := reopen(path, pass)
	a.NoError(err)
	a.Equal(id, store.key.Identity())
	a.NoError(store.Close())
}
