//go:build darwin || linux

package engine

import (
	"errors"
	"fmt"
	"os"
	"time"

	berrors "go.etcd.io/bbolt/errors"
	"golang.org/x/sys/unix"
)

const lockRetryInterval = 50 * time.Millisecond

// Lock the already opened file or directory. The caller owns the handle
// and keeps the lock until close or transfer to bbolt.
func acquireFileLock(f *os.File, timeout time.Duration) error {
	start := time.Now()
	for {
		locked, err := tryLockFile(f)
		if err != nil {
			return fmt.Errorf("lock %s: %w", f.Name(), err)
		}
		if locked {
			return nil
		}
		if timeout != 0 && time.Since(start) > timeout-lockRetryInterval {
			return berrors.ErrTimeout
		}
		time.Sleep(lockRetryInterval)
	}
}

// tryLockFile takes an exclusive flock on f without blocking and reports
// whether it got it. The lock belongs to this open file, so two handles in
// one process exclude each other as two processes do.
func tryLockFile(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, unix.EWOULDBLOCK):
		return false, nil
	default:
		return false, err
	}
}

func unlockFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
