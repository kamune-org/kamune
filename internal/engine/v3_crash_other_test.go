//go:build linux || windows

package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func checkV3ExitMetadata(t *testing.T, path string) func(bool) {
	t.Helper()
	return func(bool) {
		t.Helper()
		a := require.New(t)
		entries, err := os.ReadDir(filepath.Dir(path))
		a.NoError(err)
		a.Len(entries, 1)
		a.Equal(filepath.Base(path), entries[0].Name())
	}
}
