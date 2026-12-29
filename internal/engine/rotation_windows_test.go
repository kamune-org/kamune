//go:build kamune_v3_integration

package engine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRotationWindowsCleanupAfterFailedOpen(t *testing.T) {
	a := require.New(t)
	f, o, pass := rotationOwner(t)
	stage, err := stageRotation(f)
	if errors.Is(err, ErrSameFileReopen) {
		a.NoError(f.CheckUnlock(o, pass))
		t.Log("directory does not permit private staging")
		return
	}
	a.NoError(err)
	// Simulate Bolt taking and closing the handle on a failed Open.
	a.NoError(stage.file.Close())
	a.NoError(stage.finish(false))
	entries, err := os.ReadDir(filepath.Dir(f.path))
	a.NoError(err)
	a.Len(entries, 1)
	a.NoError(f.CheckUnlock(o, pass))
	a.Error(os.Rename(f.path, f.path+".moved"))
}
