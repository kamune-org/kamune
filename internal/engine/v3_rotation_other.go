//go:build (!kamune_v3_profile || kamune_v3_integration) && !windows && !linux && !darwin

package engine

func stageV3Rotation(*V3File) (*v3RotationStage, error) {
	return nil, ErrV3Reopen
}
