//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"errors"
	"os"
	"path/filepath"
)

func (l *storeLocation) rotationDir() (*os.File, string, error) {
	base, name := filepath.Split(l.path)
	if base == "" {
		base = "."
	}
	dir, err := os.Open(base)
	if err != nil {
		return nil, "", err
	}
	if err = trustedRotationDir(dir); err != nil {
		return nil, "", errors.Join(err, dir.Close())
	}
	return dir, name, nil
}

func (*storeLocation) releaseRotation(dir *os.File) error { return dir.Close() }
