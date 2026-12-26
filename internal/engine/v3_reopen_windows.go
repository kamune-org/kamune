package engine

import (
	"errors"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/windows"
)

func openV3Input(path string) (*os.File, error) { return os.Open(path) }

var reOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// ReOpenFile targets the original object. Sharing reads only excludes
// competing writers and deletion before Bolt releases its read lock.
func promoteV3(_ *v3Location, f *os.File) (*os.File, error) {
	defer runtime.KeepAlive(f)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(
		windows.Handle(f.Fd()), &info,
	); err != nil || info.NumberOfLinks != 1 {
		return nil, errors.Join(ErrV3Reopen, err)
	}
	if err := reOpenFile.Find(); err != nil {
		return nil, errors.Join(ErrV3Reopen, err)
	}
	h, _, err := reOpenFile.Call(f.Fd(),
		windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ, 0)
	if windows.Handle(h) == windows.InvalidHandle {
		return nil, errors.Join(ErrV3Reopen, err)
	}
	return os.NewFile(h, f.Name()), nil
}

// The share restriction is already held for the life of the new handle.
func excludeV3Writers(*os.File, time.Duration) error { return nil }
