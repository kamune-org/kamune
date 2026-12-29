//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import "os"

func (l *storeLocation) rotationDir() (*os.File, string, error) {
	return l.dir, storeLeaf, l.checkDir()
}

func (l *storeLocation) releaseRotation(*os.File) error { return l.close() }
