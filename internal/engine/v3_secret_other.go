//go:build kamune_v3_integration && !darwin && !linux && !windows

package engine

import "os"

func V3TestOpenSecret(string) (*os.File, error) {
	return nil, ErrV3Reopen
}
