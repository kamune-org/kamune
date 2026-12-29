//go:build kamune_v3_integration

package client

import (
	"context"
	"net/netip"
	"time"
)

type V3DirectUDPRequest struct {
	ProfileID string `json:"profile_id"`
	ContactID string `json:"contact_id"`
	Local     string `json:"local_address"`
	Peer      string `json:"peer_address"`
	Previous  string `json:"previous_chat_id"`
	Listen    bool   `json:"listen"`
}

// The caller explicitly arranges both endpoints on every connection.
// Never infer a relay, contact, fallback or unkeyed first-contact path.
func (c *V3Client) OpenDirectUDP(
	r V3DirectUDPRequest,
) (V3ChatHandle, error) {
	var zero V3ChatHandle
	local, err := netip.ParseAddrPort(r.Local)
	if err != nil || c.application == Terminal {
		return zero, ErrV3Request
	}
	target, err := netip.ParseAddrPort(r.Peer)
	if err != nil {
		return zero, ErrV3Request
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	x, prev, err := c.prepareChat(V3ChatRequest{
		ProfileID: r.ProfileID, ContactID: r.ContactID, Listen: r.Listen,
		Previous: r.Previous,
	}, directUDP)
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(x.ctx, 2*time.Minute)
	x.setup = ctx
	u, err := x.app.PrepareUDP(ctx, local, target, r.Listen, prev)
	if err != nil {
		cancel()
		x.stop()
		return zero, err
	}
	x.direct = &u
	x.handle.Address = u.Address()
	c.registerChat(x, r.Previous)
	go x.run(x.ctx, ctx, cancel, u.Open)
	return x.handle, nil
}

// Test harness only. Neither adapter exposes socket failure as a command.
func (c *V3Client) V3TestDropDirect(profile, id string) error {
	x, err := c.lookup(profile, id)
	if err != nil || x.direct == nil || x.wire.Load() == nil {
		return ErrV3Chat
	}
	return x.direct.DropSocket()
}
