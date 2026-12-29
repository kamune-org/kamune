//go:build (kamune_v3_integration || kamune_v3_profile) && (darwin || linux || windows)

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
	created, err := InitializeV3File(path, pass)
	a.NoError(err)
	selected, err := InspectV3File(path)
	a.NoError(err)
	a.Equal(created.Account(), selected.Account())
	_, err = InitializeV3File(other, pass)
	a.NoError(err)
	a.NoError(os.Rename(path, filepath.Join(dir, "old")))
	a.NoError(os.Rename(other, path))
	before, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	for _, f := range []*V3File{created, selected} {
		_, err := f.Open(pass)
		a.ErrorIs(err, ErrV3Changed)
	}
	after, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	a.Equal(before, after)
}
