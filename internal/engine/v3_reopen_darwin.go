package engine

import (
	"crypto/rand"
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Darwin's /dev/fd duplicates access rights. Use a private alias on the
// trusted local boot volume instead. The only writable lookup is relative
// to the pinned scratch directory, after checking the alias itself.
func promoteV3(f *os.File) (out *os.File, err error) {
	defer runtime.KeepAlive(f)
	src, err := v3Source(f)
	if err != nil {
		return nil, err
	}
	const dirFlags = unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	parent, err := unix.Open("/private/tmp", dirFlags, 0)
	if err != nil {
		return nil, errors.Join(ErrV3Reopen, err)
	}
	// Only remove entries created by this call, in reverse order. A
	// failed cleanup disqualifies even an otherwise successful handoff.
	defer func() {
		err = errors.Join(err, unix.Close(parent))
		if err != nil {
			if out != nil {
				err = errors.Join(err, out.Close())
				out = nil
			}
			err = errors.Join(ErrV3Reopen, err)
		}
	}()
	var fs unix.Statfs_t
	if err = unix.Fstatfs(parent, &fs); err != nil ||
		fs.Flags&(unix.MNT_LOCAL|unix.MNT_IGNORE_OWNERSHIP) != unix.MNT_LOCAL {
		return nil, errors.Join(ErrV3Reopen, err)
	}
	var st unix.Stat_t
	if err = unix.Fstat(parent, &st); err != nil || st.Dev != src.Dev ||
		st.Uid != 0 || st.Mode&unix.S_ISVTX == 0 || !noV3ACL(parent) {
		return nil, errors.Join(ErrV3Reopen, err)
	}
	name := ".kamune-" + rand.Text()
	if err = unix.Mkdirat(parent, name, 0700); err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, unix.Unlinkat(parent, name, unix.AT_REMOVEDIR))
	}()
	dir, err := unix.Openat(parent, name, dirFlags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, unix.Close(dir)) }()
	if err = unix.Fstat(dir, &st); err != nil || st.Dev != src.Dev ||
		st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 || !noV3ACL(dir) {
		return nil, errors.Join(ErrV3Reopen, err)
	}
	const alias = "store"
	// Avoid touching a stale name even for a temporary link. A rename
	// can still race linkat, so check the resulting alias separately.
	err = unix.Fstatat(unix.AT_FDCWD, f.Name(), &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || st.Dev != src.Dev || st.Ino != src.Ino || st.Nlink != 1 {
		return nil, errors.Join(ErrV3Changed, err)
	}
	if err = unix.Linkat(unix.AT_FDCWD, f.Name(), dir, alias, 0); err != nil {
		return nil, err
	}
	out, err = openV3Alias(dir, alias, f.Name(), src)
	err = errors.Join(err, unix.Unlinkat(dir, alias, 0))
	if err == nil {
		_, err = v3Source(f)
	}
	return out, err
}

func openV3Alias(
	dir int, alias, path string, src unix.Stat_t,
) (*os.File, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dir, alias, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Dev != src.Dev || st.Ino != src.Ino || st.Nlink != 2 {
		return nil, errors.Join(ErrV3Changed, err)
	}
	flags := unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Openat(dir, alias, flags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// Mode bits alone don't rule out inherited ACL access. Darwin's
// fgetattrlist returns a length and an attrreference_t (offset, length)
// for ATTR_CMN_EXTENDED_SECURITY. Require an empty security attribute.
func noV3ACL(fd int) bool {
	attrs := unix.Attrlist{
		Bitmapcount: unix.ATTR_BIT_MAP_COUNT,
		Commonattr:  unix.ATTR_CMN_EXTENDED_SECURITY,
	}
	var result [3]uint32
	_, _, errno := syscall.Syscall6(syscall.SYS_FGETATTRLIST, uintptr(fd),
		uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&result)),
		unsafe.Sizeof(result), unix.FSOPT_REPORT_FULLSIZE, 0)
	return errno == 0 && result[0] == 12 && result[2] == 0
}
