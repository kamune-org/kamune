//go:build unix

package main

import (
	"os"
	"syscall"
)

// Inherited pipes can start in blocking mode. Enroll a duplicate in
// Go's poller so Close can wake a pending read or write on shutdown.
// Do not change terminal or regular file flags.
func processStream(f *os.File) (*os.File, error) {
	info, err := f.Stat()
	if err != nil || info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
		return f, err
	}
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(fd)
	if err := syscall.SetNonblock(fd, true); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), f.Name()), nil
}
