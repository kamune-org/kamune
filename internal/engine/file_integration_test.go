//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestActiveFileTransfer(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("synthetic passphrase")
	f, err := InitializeFile(path, pass)
	a.NoError(err)
	first, err := f.Open(pass)
	a.NoError(err)
	defer func() { a.NoError(first.Close()) }()
	before := pinSnapshot(t, first.Pins)
	a.ErrorIs(f.CheckUnlock(first, []byte("wrong")), ErrWrongPassphrase)
	a.Equal(before, pinSnapshot(t, first.Pins))
	a.NoError(f.CheckUnlock(first, pass))
	current, err := first.Pins.Commit(t.Context(), before, syntheticPeer(t, 14))
	a.NoError(err)
	writer := first.Brokers.store.db
	second, err := f.Transfer(first, pass)
	a.NoError(err)
	defer func() { a.NoError(second.Close()) }()
	a.Same(writer, second.Brokers.store.db)
	a.False(first.Key.SameActive(second.Key))
	a.Equal(first.Key.Identity(), second.Key.Identity())
	a.ErrorIs(first.CheckBrokerOwner(), ErrClosed)
	got := pinSnapshot(t, second.Pins)
	a.NotSame(before.Scope, got.Scope)
	a.Equal(current.Identity, got.Identity)
}
