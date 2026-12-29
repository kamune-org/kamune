//go:build (!kamune_v3_profile || kamune_v3_integration) && (darwin || linux)

package engine

import (
	"encoding/hex"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func trustedRotationDir(dir *os.File) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0022 != 0 ||
		st.Uid != uint32(os.Geteuid()) {
		return ErrSameFileReopen
	}
	held, err := dir.Stat()
	if err != nil {
		return err
	}
	current, err := os.Stat(dir.Name())
	if err != nil || !os.SameFile(held, current) {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

// Bind a private leaf to its descriptor before rename or cleanup.
func checkRotationLeaf(dir int, name string, want os.FileInfo) error {
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Openat(dir, name, flags, 0)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	f := os.NewFile(uintptr(fd), name)
	now, err := f.Stat()
	if err != nil || !os.SameFile(want, now) {
		return errors.Join(ErrChanged, err, f.Close())
	}
	_, err = fileSource(f)
	return errors.Join(err, f.Close())
}

func stageRotation(f *File) (*rotationStage, error) {
	loc, err := pinLocation(f.path, false)
	if err != nil {
		return nil, err
	}
	dir, leaf, err := loc.rotationDir()
	if err != nil {
		return nil, errors.Join(err, loc.close())
	}
	closeDir := func() error { return loc.releaseRotation(dir) }
	fd := int(dir.Fd())
	check := func(info os.FileInfo) error {
		if err := trustedRotationDir(dir); err != nil {
			return err
		}
		if err := loc.check(info); err != nil {
			return err
		}
		return checkRotationLeaf(fd, leaf, info)
	}
	if err := check(f.info); err != nil {
		return nil, errors.Join(err, closeDir())
	}
	name := ".kamune-" + hex.EncodeToString(randomBytes(16))
	flags := unix.O_RDWR | unix.O_CREAT | unix.O_EXCL |
		unix.O_CLOEXEC | unix.O_NOFOLLOW
	n, err := unix.Openat(fd, name, flags, 0600)
	if err != nil {
		return nil, errors.Join(err, closeDir())
	}
	file := os.NewFile(uintptr(n), name)
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close(), closeDir())
	}
	finish := func(changed bool) error {
		var err error
		if !changed {
			if err = checkRotationLeaf(fd, name, info); err == nil {
				err = unix.Unlinkat(fd, name, 0)
			}
		}
		return errors.Join(err, closeDir())
	}
	if _, err = fileSource(file); err != nil {
		return nil, errors.Join(err, finish(false), file.Close())
	}
	publish := func() (bool, error) {
		if err := check(f.info); err != nil {
			return false, err
		}
		if err := checkRotationLeaf(fd, name, info); err != nil {
			return false, err
		}
		if err := unix.Renameat(fd, name, fd, leaf); err != nil {
			return false, err
		}
		return true, errors.Join(dir.Sync(), check(info))
	}
	return &rotationStage{file, info, publish, finish}, nil
}
