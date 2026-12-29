//go:build kamune_v3_profile && !kamune_v3_integration

package client

import "context"

// Offline builds have no session machinery or network entry points.
// They exercise storage selection and shutdown in real executables.
type clientRuntime struct{}
type channels struct{}

func NewOffline(
	ctx context.Context, application uint8, keys Keychain,
) (*Client, error) {
	return newWithRuntime(ctx, application, keys, clientRuntime{})
}

func (*clientState) invalidate()          {}
func (*clientState) start(*Profile) error { return nil }
func (*channels) stop() error             { return nil }
