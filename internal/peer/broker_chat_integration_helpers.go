//go:build kamune_v3_integration

package peer

// Compare the verified session without exporting its identifier.
func (c V3BrokerChat) SameSession(other V3BrokerChat) bool {
	return c.id.valid() && c.id == other.id
}

// A chat-only reader must never consume a pairing action.
func (c V3BrokerChat) Receive() ([]byte, error) {
	if c.r.recordState != nil && c.r.pair != nil {
		return nil, ErrPairState
	}
	ev, err := c.Next()
	return ev.Data, err
}
