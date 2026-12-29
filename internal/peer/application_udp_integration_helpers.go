//go:build kamune_v3_integration

package peer

// Exercise a real socket failure without sending an authenticated close.
func (u V3DirectUDP) DropSocket() error {
	return u.order.selection.socket.Close()
}
