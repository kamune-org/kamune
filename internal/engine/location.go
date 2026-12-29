//go:build !darwin

package engine

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// Platforms with handle-based promotion use the database file directly.
type storeLocation struct {
	path string
}

func pinLocation(path string, _ bool) (*storeLocation, error) {
	return &storeLocation{path: path}, nil
}

func (l *storeLocation) open(create bool) (*os.File, error) {
	if create {
		return os.OpenFile(l.path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	}
	return openInput(l.path)
}

func (l *storeLocation) check(info os.FileInfo) error {
	return checkPath(l.path, info)
}

func (l *storeLocation) sync() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(filepath.Dir(l.path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (*storeLocation) close() error { return nil }
