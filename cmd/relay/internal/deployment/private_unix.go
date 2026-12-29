//go:build unix

package deployment

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func makePrivate(path string) error { return os.Mkdir(path, 0700) }

func createKey(tmp string) (*os.File, error) {
	return os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
}

func private(f *os.File, dir bool) bool {
	info, err := f.Stat()
	if err != nil || !noACL(f) {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return false
	}
	if dir {
		return info.Mode() == os.ModeDir|0700
	}
	return info.Mode() == 0600 && st.Nlink == 1
}

// Link never replaces a previously published key. Load rejects the
// intermediate two-link state, even if the staged name was moved.
func publish(dir *os.File, tmp, dst string) error {
	if err := os.Link(tmp, dst); err != nil {
		return err
	}
	if err := os.Remove(tmp); err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		return err
	}
	parent, err := os.Open(filepath.Dir(dir.Name()))
	if err != nil {
		return err
	}
	return errors.Join(parent.Sync(), parent.Close())
}
