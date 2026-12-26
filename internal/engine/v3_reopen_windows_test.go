package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestV3ReopenWindowsSharing(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	_, err := createV3Store(path, pass)
	a.NoError(err)

	// A prior handle can grant read sharing but still hold write access.
	prior, err := os.OpenFile(path, os.O_RDWR, 0)
	a.NoError(err)
	db, err := reopenV3(path, pass)
	a.ErrorIs(err, windows.ERROR_SHARING_VIOLATION)
	a.Nil(db)
	a.NoError(prior.Close())

	db, err = reopenV3(path, pass)
	a.NoError(err)
	other, err := os.OpenFile(path, os.O_RDWR, 0)
	a.ErrorIs(err, windows.ERROR_SHARING_VIOLATION)
	a.Nil(other)
	a.Error(os.Rename(path, path+".moved"))
	a.NoError(db.Close())
	next, err := reopenV3(path, pass)
	a.NoError(err)
	a.NoError(next.Close())
}
