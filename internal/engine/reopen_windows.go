package engine

import (
	"errors"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/windows"
)

func openInput(path string) (*os.File, error) { return os.Open(path) }

var reOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// ReOpenFile targets the original object. Sharing reads only excludes
// competing writers and deletion before Bolt releases its read lock.
func promoteFile(_ *storeLocation, f *os.File) (*os.File, error) {
	defer runtime.KeepAlive(f)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(
		windows.Handle(f.Fd()), &info,
	); err != nil || info.NumberOfLinks != 1 {
		return nil, errors.Join(ErrSameFileReopen, err)
	}
	if err := reOpenFile.Find(); err != nil {
		return nil, errors.Join(ErrSameFileReopen, err)
	}
	h, _, err := reOpenFile.Call(f.Fd(),
		windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ, 0)
	if windows.Handle(h) == windows.InvalidHandle {
		return nil, errors.Join(ErrSameFileReopen, err)
	}
	return os.NewFile(h, f.Name()), nil
}

// The share restriction is already held for the life of the new handle.
func excludeWriters(*os.File, time.Duration) error { return nil }
