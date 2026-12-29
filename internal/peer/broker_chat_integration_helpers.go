//go:build kamune_v3_integration

package peer

// TestAdvertise installs a synthetic application catalog only in
// integration builds. Use the regular preflight, writer and record path.
func (c BrokerChat) TestAdvertise(offers []Capability) error {
	list := make(advertisement, len(offers))
	known := catalog{applications: make(handlers)}
	for i, f := range offers {
		list[i] = offer{id: f.Identifier, versions: f.Versions}
		for _, v := range f.Versions {
			known.applications[protocol{f.Identifier, v}] = map[uint16]int{1: 32}
		}
	}
	return c.r.advertise(list, known)
}

// Compare the verified session without exporting its identifier.
func (c BrokerChat) SameSession(other BrokerChat) bool {
	return c.id.valid() && c.id == other.id
}

// A chat-only reader must never consume a pairing action.
func (c BrokerChat) Receive() ([]byte, error) {
	if c.r.recordState != nil && c.r.pair != nil {
		return nil, ErrPairState
	}
	ev, err := c.Next()
	return ev.Data, err
}
