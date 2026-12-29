//go:build (!kamune_v3_profile || kamune_v3_integration) && !darwin && !linux && !windows

package engine

import "os"

func OpenSecret(string) (*os.File, error) {
	return nil, ErrSameFileReopen
}
