//go:build !darwin && !linux && !windows

package engine

import (
	"os"
	"time"
)

func openInput(path string) (*os.File, error) { return os.Open(path) }

func promoteFile(*storeLocation, *os.File) (*os.File, error) {
	return nil, ErrSameFileReopen
}

func excludeWriters(*os.File, time.Duration) error { return ErrSameFileReopen }
