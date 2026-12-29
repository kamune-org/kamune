//go:build kamune_v3_integration

package client

func (c *Client) TestAdvertise(
	profile, id, attachment string, offers []Capability,
) error {
	wire, err := c.connection(profile, id, attachment)
	if err != nil {
		return err
	}
	return wire.TestAdvertise(offers)
}
