//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import "os"

func (l *v3Location) rotationDir() (*os.File, string, error) {
	return l.dir, v3Leaf, l.checkDir()
}

func (l *v3Location) releaseRotation(*os.File) error { return l.close() }
