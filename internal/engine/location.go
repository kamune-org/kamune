//go:build !darwin

package engine

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// Platforms with handle-based promotion use the database file directly.
type v3Location struct {
	path string
}

func pinV3(path string, _ bool) (*v3Location, error) {
	return &v3Location{path: path}, nil
}

func (l *v3Location) open(create bool) (*os.File, error) {
	if create {
		return os.OpenFile(l.path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	}
	return openV3Input(l.path)
}

func (l *v3Location) check(info os.FileInfo) error {
	return checkV3Path(l.path, info)
}

func (l *v3Location) sync() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(filepath.Dir(l.path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (*v3Location) close() error { return nil }
