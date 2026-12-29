//go:build kamune_v3_integration

package client

import "testing"

// Test harness only. Neither adapter exposes socket failure as a command.
func (c *V3Client) V3TestDropDirect(profile, id string) error {
	if !testing.Testing() {
		return ErrV3Chat
	}
	x, err := c.lookup(profile, id)
	if err != nil || x.direct == nil || x.wire.Load() == nil {
		return ErrV3Chat
	}
	return x.direct.DropSocket()
}
