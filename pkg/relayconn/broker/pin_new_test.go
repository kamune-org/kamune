//go:build kamune_v3_integration

package broker

import (
	"context"

	"github.com/kamune-org/kamune/internal/peer"
)

// Spend a single protected reusable match. Only the original peer
// owner can begin setup. The broker job covers dispatch, never the
// peer verifier, Confirm or chat. No stream probe precedes ClientHello.
func (p *pinned) pairedNew(
	ctx context.Context, h *registrationHandle, local peer.V3BrokerPeers,
	verify peer.V3BrokerVerifier,
) (peer.V3BrokerChat, error) {
	a, err := p.launchPair(ctx, h, p.owner.role)
	if err != nil {
		return peer.V3BrokerChat{}, err
	}
	v := a.runNew(ctx, local, verify)
	return v.chat, v.err
}

func (a *pinLaunch) runNew(
	ctx context.Context, local peer.V3BrokerPeers, verify peer.V3BrokerVerifier,
) pinStandingResult {
	defer a.dropUnusedPair()
	var v pinStandingResult
	v.chat, v.err = a.pair.path.New(ctx, local, verify, func(ctx context.Context) (peer.V3BrokerStream, error) {
		s, err := a.openPair(ctx)
		v.transport = err == nil
		return s, err
	})
	return v
}
