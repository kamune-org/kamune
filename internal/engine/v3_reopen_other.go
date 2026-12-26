//go:build !darwin && !linux && !windows

package engine

import (
	"os"
	"time"
)

func openV3Input(path string) (*os.File, error) { return os.Open(path) }

func promoteV3(*v3Location, *os.File) (*os.File, error) {
	return nil, ErrV3Reopen
}

func excludeV3Writers(*os.File, time.Duration) error { return ErrV3Reopen }
