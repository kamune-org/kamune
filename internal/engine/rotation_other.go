//go:build (!kamune_v3_profile || kamune_v3_integration) && !windows && !linux && !darwin

package engine

func stageRotation(*File) (*rotationStage, error) {
	return nil, ErrSameFileReopen
}
