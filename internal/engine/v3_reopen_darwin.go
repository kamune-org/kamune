package engine

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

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

// The public store path on Darwin is a directory. Only the engine owns
// the private leaf. Every operation changing this namespace must take
// the directory lock, including any future compaction or replacement.
const v3Leaf = "store.bolt"

type v3Location struct {
	dir    *os.File
	parent *os.File
	path   string
}

func pinV3(path string, create bool) (*v3Location, error) {
	// Preserve the caller's spelling, including intermediate symlinks.
	base, name := filepath.Split(path)
	if name == "" || name == "." || name == ".." {
		return nil, ErrV3Format
	}
	if base == "" {
		base = "."
	}
	parent, err := os.Open(base)
	if err != nil {
		return nil, err
	}
	loc := &v3Location{parent: parent, path: path + "/" + v3Leaf}
	if err := loc.pin(path, name, create); err != nil {
		return nil, errors.Join(err, loc.close())
	}
	return loc, nil
}

func (l *v3Location) pin(path, name string, create bool) error {
	defer runtime.KeepAlive(l)
	parent := int(l.parent.Fd())
	if create {
		// Require a trusted parent for the mkdirat to openat interval.
		if err := checkV3Directory(parent, false); err != nil {
			return err
		}
		if err := unix.Mkdirat(parent, name, 0700); err != nil {
			return err
		}
	}
	flags := unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(parent, name, flags, 0)
	if err != nil {
		if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
			return errors.Join(ErrV3Format, err)
		}
		return err
	}
	l.dir = os.NewFile(uintptr(fd), path)
	if err := (&fileLock{f: l.dir}).acquire(5 * time.Second); err != nil {
		return err
	}
	return l.checkDir()
}

func checkV3Directory(fd int, private bool) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil ||
		fs.Flags&(unix.MNT_LOCAL|unix.MNT_IGNORE_OWNERSHIP) != unix.MNT_LOCAL {
		return errors.Join(ErrV3Reopen, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) ||
		st.Mode&0022 != 0 || !noV3ACL(fd) {
		return ErrV3Reopen
	}
	if private && st.Mode&0777 != 0700 {
		return ErrV3Format
	}
	return nil
}

func (l *v3Location) checkDir() error {
	defer runtime.KeepAlive(l)
	if err := checkV3Directory(int(l.dir.Fd()), true); err != nil {
		return err
	}
	held, err := l.dir.Stat()
	if err != nil {
		return err
	}
	now, err := os.Lstat(l.dir.Name())
	if err != nil || !now.IsDir() || !os.SameFile(held, now) {
		return errors.Join(ErrV3Changed, err)
	}
	return nil
}

func (l *v3Location) check(info os.FileInfo) error {
	if err := l.checkDir(); err != nil {
		return err
	}
	return checkV3Path(l.path, info)
}

func (l *v3Location) open(create bool) (*os.File, error) {
	flags := unix.O_RDONLY
	if create {
		flags = unix.O_RDWR | unix.O_CREAT | unix.O_EXCL
	}
	return l.openLeaf(flags)
}

func (l *v3Location) openLeaf(flags int) (*os.File, error) {
	defer runtime.KeepAlive(l)
	flags |= unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	fd, err := unix.Openat(int(l.dir.Fd()), v3Leaf, flags, 0600)
	if err != nil {
		return nil, errors.Join(ErrV3Format, err)
	}
	return os.NewFile(uintptr(fd), l.path), nil
}

// Check the ACL both before promotion and under the exclusive lock.
func v3FileAccess(f *os.File) bool {
	defer runtime.KeepAlive(f)
	return noV3ACL(int(f.Fd()))
}

// The pinned directory and its advisory lock protect this private lookup
// from public path replacement and from cooperating namespace writers.
// No temporary name, link, mode change or recovery cleanup is needed.
func promoteV3(l *v3Location, f *os.File) (*os.File, error) {
	defer runtime.KeepAlive(l)
	defer runtime.KeepAlive(f)
	src, err := v3Source(f)
	if err != nil {
		return nil, err
	}
	if err := l.checkDir(); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	err = unix.Fstatat(int(l.dir.Fd()), v3Leaf, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || st.Dev != src.Dev || st.Ino != src.Ino || st.Nlink != 1 {
		return nil, errors.Join(ErrV3Changed, err)
	}
	return l.openLeaf(unix.O_RDWR)
}

func (l *v3Location) sync() error {
	if err := l.checkDir(); err != nil {
		return err
	}
	return errors.Join(l.dir.Sync(), l.parent.Sync())
}

func (l *v3Location) close() error {
	var err error
	if l.dir != nil {
		err = l.dir.Close()
	}
	return errors.Join(err, l.parent.Close())
}
