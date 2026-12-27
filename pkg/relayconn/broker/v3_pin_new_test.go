//go:build kamune_v3_integration

package broker

import (
	"context"

	"github.com/kamune-org/kamune/internal/peer"
)

// Spend a single protected reusable match. Only the original peer
// owner can begin setup. The broker job covers dispatch, never the
// peer verifier, Confirm or chat. No stream probe precedes ClientHello.
func (p *pinnedV3) pairedNew(
	ctx context.Context, h *v3Handle, local peer.V3TestBrokerPeers,
	verify peer.V3TestBrokerVerifier,
) (peer.V3TestBrokerChat, error) {
	a, err := p.launchPair(ctx, h, p.owner.role)
	if err != nil {
		return peer.V3TestBrokerChat{}, err
	}
	v := a.runNew(ctx, local, verify)
	return v.chat, v.err
}

func (a *pinLaunchV3) runNew(
	ctx context.Context, local peer.V3TestBrokerPeers, verify peer.V3TestBrokerVerifier,
) pinStandingResultV3 {
	defer a.dropUnusedPair()
	var v pinStandingResultV3
	v.chat, v.err = a.pair.path.New(ctx, local, verify, func(ctx context.Context) (peer.V3TestBrokerStream, error) {
		s, err := a.openPair(ctx)
		v.transport = err == nil
		return s, err
	})
	return v
}

func (a *pinLaunchV3) openPair(ctx context.Context) (peer.V3TestBrokerStream, error) {
	// Use the pending peer's child, including shutdown of its owner.
	a.ctx = ctx
	if a.v.response.role == v3Listen {
		return a.acceptPair()
	}
	return a.dialPair()
}

// A refusal before dispatch still spends the launch. Once claimed,
// only the selected path driver may release its job and socket.
func (a *pinLaunchV3) dropUnusedPair() {
	if !a.pair.claimed.CompareAndSwap(false, true) {
		return
	}
	a.pair.retire()
	if a.v.response.role == v3Dial {
		_ = a.p.driver.endpoint.Close()
	}
	a.done()
}
