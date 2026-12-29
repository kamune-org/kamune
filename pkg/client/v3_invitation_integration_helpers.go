//go:build kamune_v3_integration

package client

import (
	"context"
	"net"
)

// Used by the guarded native UDP tests, never an application binding.
func (c *V3Client) V3TestBrokerSocket(
	socket func(context.Context) (net.PacketConn, error),
) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active.broker.V3TestSocket(socket)
}
