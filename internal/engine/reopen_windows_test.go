package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestReopenWindowsSharing(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	_, err := createStore(path, pass)
	a.NoError(err)

	// A prior handle can grant read sharing but still hold write access.
	prior, err := os.OpenFile(path, os.O_RDWR, 0)
	a.NoError(err)
	db, err := reopen(path, pass)
	a.ErrorIs(err, windows.ERROR_SHARING_VIOLATION)
	a.Nil(db)
	a.NoError(prior.Close())

	// Cover the interval before Bolt acquires its exclusive lock too.
	checkSharing := func() {
		t.Helper()
		other, err := os.OpenFile(path, os.O_RDWR, 0)
		a.ErrorIs(err, windows.ERROR_SHARING_VIOLATION)
		a.Nil(other)
		a.Error(os.Rename(path, path+".moved"))
	}
	c, err := prepare(path, pass, promoteFile)
	a.NoError(err)
	checkSharing()
	db, err = c.finish(pass, time.Second)
	a.NoError(err)
	checkSharing()
	a.NoError(db.Close())
	next, err := reopen(path, pass)
	a.NoError(err)
	a.NoError(next.Close())
}
