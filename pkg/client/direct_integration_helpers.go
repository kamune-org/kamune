//go:build kamune_v3_integration

package client

import "testing"

// Test harness only. Neither adapter exposes socket failure as a command.
func (c *Client) TestDropDirect(profile, id string) error {
	if !testing.Testing() {
		return ErrChat
	}
	x, err := c.lookup(profile, id)
	if err != nil || x.direct == nil || x.wire.Load() == nil {
		return ErrChat
	}
	return x.direct.DropSocket()
}
