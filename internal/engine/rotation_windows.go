//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Allow only a fixed local volume, a non-reparse directory and an
// owner/DACL that confines access to this user, SYSTEM and admins.
func rotationParent(h windows.Handle, user *windows.SID) error {
	return checkLocal(h, user, true)
}

// A private credential file must have just one link and grant access
// only to its owner. The rotation directory can also admit system ACLs.
func checkLocal(h windows.Handle, user *windows.SID, dir bool) error {
	var path [32768]uint16
	n, err := windows.GetFinalPathNameByHandle(h, &path[0], uint32(len(path)), 0)
	if err != nil || n >= uint32(len(path)) {
		return errors.Join(ErrSameFileReopen, err)
	}
	resolved := strings.TrimPrefix(windows.UTF16ToString(path[:n]), `\\?\`)
	vol := filepath.VolumeName(resolved)
	root, err := windows.UTF16PtrFromString(vol + `\`)
	if err != nil || len(vol) != 2 ||
		windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return ErrSameFileReopen
	}
	var st windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(h, &st)
	isDir := st.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if err != nil || isDir != dir ||
		!dir && st.NumberOfLinks != 1 ||
		st.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.Join(ErrSameFileReopen, err)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if !dir {
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			return ErrSameFileReopen
		}
	}
	trusted := func(s *windows.SID) bool {
		return s != nil && (user.Equals(s) || dir &&
			(s.IsWellKnown(windows.WinLocalSystemSid) ||
				s.IsWellKnown(windows.WinBuiltinAdministratorsSid)))
	}
	owner, _, err := sd.Owner()
	if err != nil || !trusted(owner) {
		return errors.Join(ErrSameFileReopen, err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.Join(ErrSameFileReopen, err)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			!trusted((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			return ErrSameFileReopen
		}
	}
	return nil
}

// Resolve both leaves relative to the same directory handle. An
// existing leaf is opened only for metadata with full sharing.
func rotationLeaf(
	dir windows.Handle, name string, create *windows.SECURITY_DESCRIPTOR,
) (*os.File, error) {
	text, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: text,
		Attributes:         windows.OBJ_DONT_REPARSE | windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: create}
	oa.Length = uint32(unsafe.Sizeof(oa))
	access := uint32(windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	share := uint32(windows.FILE_SHARE_READ)
	disposition := uint32(windows.FILE_OPEN)
	if create != nil {
		access |= windows.GENERIC_READ | windows.GENERIC_WRITE | windows.DELETE
		disposition = windows.FILE_CREATE
	} else {
		share |= windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	}
	var h windows.Handle
	err = windows.NtCreateFile(&h, access, &oa, &windows.IO_STATUS_BLOCK{}, nil,
		windows.FILE_ATTRIBUTE_NORMAL, share, disposition,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_NON_DIRECTORY_FILE|
			windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

// FILE_RENAME_INFORMATION_EX. Never retry via an unlocked pathname
// when a filesystem rejects POSIX replacement of an open target.
func rotateWindows(
	dir windows.Handle, leaf string, file *os.File,
) error {
	var info struct {
		Flags          uint32
		RootDirectory  windows.Handle
		FileNameLength uint32
		FileName       [256]uint16
	}
	name, err := windows.UTF16FromString(leaf)
	if err != nil || len(name) > len(info.FileName) {
		return ErrSameFileReopen
	}
	info.Flags = windows.FILE_RENAME_REPLACE_IF_EXISTS |
		windows.FILE_RENAME_POSIX_SEMANTICS
	info.RootDirectory = dir
	info.FileNameLength = uint32(len(name)-1) * 2
	copy(info.FileName[:], name)
	const fileRenameInformationEx = 65
	return windows.NtSetInformationFile(windows.Handle(file.Fd()),
		&windows.IO_STATUS_BLOCK{}, (*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)), fileRenameInformationEx)
}

func stageRotation(f *File) (*rotationStage, error) {
	base, leaf := filepath.Split(f.path)
	// Keep the parent's last component visible to OPEN_REPARSE_POINT.
	for len(base) > len(filepath.VolumeName(base))+1 &&
		os.IsPathSeparator(base[len(base)-1]) {
		base = base[:len(base)-1]
	}
	if base == "" {
		base = "."
	}
	if leaf == "" || strings.Contains(leaf, ":") ||
		strings.TrimRight(leaf, " .") != leaf {
		return nil, ErrSameFileReopen
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid
	sd, err := windows.SecurityDescriptorFromString(
		"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sid.String() + ")")
	if err != nil {
		return nil, err
	}
	path, err := windows.UTF16PtrFromString(base)
	if err != nil {
		return nil, err
	}
	dir, err := windows.CreateFile(path, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	check := func(name string, want os.FileInfo) error {
		if err := rotationParent(dir, sid); err != nil {
			return err
		}
		file, err := rotationLeaf(dir, name, nil)
		if err != nil {
			return err
		}
		defer file.Close()
		var st windows.ByHandleFileInformation
		err = windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &st)
		if err != nil || st.NumberOfLinks != 1 ||
			st.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.Join(ErrSameFileReopen, err)
		}
		info, err := file.Stat()
		if err != nil || !os.SameFile(want, info) {
			return errors.Join(ErrChanged, err)
		}
		if name == leaf {
			return checkPath(f.path, want)
		}
		return nil
	}
	if err = check(leaf, f.info); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(dir))
	}
	tmp := ".kamune-" + hex.EncodeToString(randomBytes(16))
	file, err := rotationLeaf(dir, tmp, sd)
	if err != nil {
		return nil, errors.Join(err, windows.CloseHandle(dir))
	}
	// Bolt takes ownership even on an unsuccessful Open. Keep the
	// same file object alive for handle-based cleanup in that case.
	var cleanup windows.Handle
	proc := windows.CurrentProcess()
	handle := windows.Handle(file.Fd())
	err = windows.DuplicateHandle(proc, handle, proc, &cleanup, 0, false,
		windows.DUPLICATE_SAME_ACCESS)
	if err != nil {
		return nil, errors.Join(err, discardRotation(handle), file.Close(),
			windows.CloseHandle(dir))
	}
	finish := func(changed bool) error {
		var err error
		if !changed {
			err = discardRotation(cleanup)
		}
		return errors.Join(err, windows.CloseHandle(cleanup),
			windows.CloseHandle(dir))
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, finish(false), file.Close())
	}
	publish := func() (bool, error) {
		if err := check(leaf, f.info); err != nil {
			return false, err
		}
		if err := check(tmp, info); err != nil {
			return false, err
		}
		if err := rotateWindows(dir, leaf, file); err != nil {
			return false, errors.Join(ErrSameFileReopen, err)
		}
		return true, errors.Join(file.Sync(), check(leaf, info))
	}
	return &rotationStage{file, info, publish, finish}, nil
}

func discardRotation(handle windows.Handle) error {
	remove := uint32(windows.FILE_DISPOSITION_DELETE |
		windows.FILE_DISPOSITION_POSIX_SEMANTICS)
	return windows.NtSetInformationFile(handle, &windows.IO_STATUS_BLOCK{},
		(*byte)(unsafe.Pointer(&remove)), 4, windows.FileDispositionInformationEx)
}
