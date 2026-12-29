//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"os"

	"golang.org/x/sys/windows"
)

func OpenSecret(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, ErrSameFileReopen
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, ErrSameFileReopen
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	kind, typeErr := windows.GetFileType(h)
	if err != nil || typeErr != nil || kind != windows.FILE_TYPE_DISK ||
		checkLocal(h, user.User.Sid, false) != nil {
		_ = windows.CloseHandle(h)
		return nil, ErrSameFileReopen
	}
	return os.NewFile(uintptr(h), path), nil
}
