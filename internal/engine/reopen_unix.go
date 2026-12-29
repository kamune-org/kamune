//go:build darwin || linux

package engine

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// bbolt uses flock on this same open file description and takes over
// the existing exclusive lock when its OpenFile callback returns f.
func excludeWriters(f *os.File, wait time.Duration) error {
	if err := acquireFileLock(f, wait); err != nil {
		return err
	}
	_, err := fileSource(f)
	return err
}

func fileSource(f *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 ||
		st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 ||
		!fileAccess(f) {
		return st, ErrSameFileReopen
	}
	return st, nil
}
