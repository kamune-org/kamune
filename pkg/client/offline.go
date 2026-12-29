//go:build kamune_v3_profile && !kamune_v3_integration

package client

import "context"

// Offline builds have no session machinery or network entry points.
// They exercise storage selection and shutdown in real executables.
type v3Runtime struct{}
type v3Channels struct{}

func NewV3Offline(
	ctx context.Context, application uint8, keys V3Keychain,
) (*V3Client, error) {
	return newV3(ctx, application, keys, v3Runtime{})
}

func (*v3ClientState) invalidate()            {}
func (*v3ClientState) start(*V3Profile) error { return nil }
func (*v3Channels) stop() error               { return nil }
