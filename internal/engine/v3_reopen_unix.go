//go:build darwin || linux

package engine

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Don't block on a FIFO or follow a replacement symlink at the leaf.
func openV3Input(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
}

// bbolt uses flock on this same open file description and takes over
// the existing exclusive lock when its OpenFile callback returns f.
func excludeV3Writers(f *os.File, wait time.Duration) error {
	if err := (&fileLock{f: f}).acquire(wait); err != nil {
		return err
	}
	_, err := v3Source(f)
	return err
}

func v3Source(f *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 ||
		st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return st, ErrV3Reopen
	}
	return st, nil
}
