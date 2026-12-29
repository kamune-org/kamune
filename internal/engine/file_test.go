//go:build (kamune_v3_integration || kamune_v3_profile) && (darwin || linux || windows)

package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSelectionReplacement(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path, other := filepath.Join(dir, "db"), filepath.Join(dir, "other")
	pass := []byte("synthetic passphrase")
	created, err := InitializeFile(path, pass)
	a.NoError(err)
	selected, err := InspectFile(path)
	a.NoError(err)
	a.Equal(created.Account(), selected.Account())
	_, err = InitializeFile(other, pass)
	a.NoError(err)
	a.NoError(os.Rename(path, filepath.Join(dir, "old")))
	a.NoError(os.Rename(other, path))
	before, err := os.ReadFile(testFile(path))
	a.NoError(err)
	for _, f := range []*File{created, selected} {
		_, err := f.Open(pass)
		a.ErrorIs(err, ErrChanged)
	}
	after, err := os.ReadFile(testFile(path))
	a.NoError(err)
	a.Equal(before, after)
}
