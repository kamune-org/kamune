//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestV3SelectionReplacement(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path, other := filepath.Join(dir, "db"), filepath.Join(dir, "other")
	pass := []byte("synthetic passphrase")
	created, err := V3TestInitialize(path, pass)
	a.NoError(err)
	selected, err := V3TestInspect(path)
	a.NoError(err)
	a.Equal(created.Account(), selected.Account())
	_, err = V3TestInitialize(other, pass)
	a.NoError(err)
	a.NoError(os.Rename(path, filepath.Join(dir, "old")))
	a.NoError(os.Rename(other, path))
	before, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	for _, f := range []*V3TestFile{created, selected} {
		_, err := f.Open(pass)
		a.ErrorIs(err, ErrV3Changed)
	}
	after, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	a.Equal(before, after)
}

func TestV3ActiveFileTransfer(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("synthetic passphrase")
	f, err := V3TestInitialize(path, pass)
	a.NoError(err)
	first, err := f.Open(pass)
	a.NoError(err)
	defer func() { a.NoError(first.Close()) }()
	before := pinSnapshot(t, first.Pins)
	a.ErrorIs(f.CheckUnlock(first, []byte("wrong")), ErrWrongPassphrase)
	a.Equal(before, pinSnapshot(t, first.Pins))
	a.NoError(f.CheckUnlock(first, pass))
	current, err := first.Pins.Commit(t.Context(), before, syntheticV3Peer(t, 14))
	a.NoError(err)
	writer := first.Brokers.store.db
	second, err := f.Transfer(first, pass)
	a.NoError(err)
	defer func() { a.NoError(second.Close()) }()
	a.Same(writer, second.Brokers.store.db)
	a.False(first.Key.SameActive(second.Key))
	a.Equal(first.Key.Identity(), second.Key.Identity())
	a.ErrorIs(first.CheckBrokerOwner(), ErrV3Closed)
	got := pinSnapshot(t, second.Pins)
	a.NotSame(before.Scope, got.Scope)
	a.Equal(current.Identity, got.Identity)
}
