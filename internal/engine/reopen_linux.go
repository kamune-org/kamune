package engine

import (
	"errors"
	"os"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

// Don't block on a FIFO or follow a replacement symlink at the leaf.
func openInput(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
}

// On Linux the group mode bits bound effective ACL grants.
func fileAccess(*os.File) bool { return true }

// Use a kernel magic link in the trusted local procfs. Do not resolve
// the link to a pathname. Keep the source descriptor live throughout.
func promoteFile(_ *storeLocation, f *os.File) (*os.File, error) {
	defer runtime.KeepAlive(f)
	if _, err := fileSource(f); err != nil {
		return nil, err
	}
	dir, err := unix.Open("/proc/thread-self/fd",
		unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(ErrSameFileReopen, err)
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(dir, &fs); err != nil ||
		fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, errors.Join(ErrSameFileReopen, err, unix.Close(dir))
	}
	name := strconv.Itoa(int(f.Fd()))
	fd, err := unix.Openat(dir, name, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err = errors.Join(err, unix.Close(dir)); err != nil {
		if fd >= 0 {
			err = errors.Join(err, unix.Close(fd))
		}
		return nil, errors.Join(ErrSameFileReopen, err)
	}
	return os.NewFile(uintptr(fd), f.Name()), nil
}
