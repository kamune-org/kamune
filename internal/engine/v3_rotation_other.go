//go:build kamune_v3_integration && !windows && !linux && !darwin

package engine

func stageV3Rotation(*V3TestFile) (*v3RotationStage, error) {
	return nil, ErrV3Reopen
}
