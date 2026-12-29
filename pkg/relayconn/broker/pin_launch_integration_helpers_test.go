//go:build kamune_v3_integration

package broker

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/udppath"
)

func (p *pinnedV3) launch(ctx context.Context, h *v3Handle, side byte) (*pinLaunchV3, error) {
	return p.launchFor(ctx, h, side, invitation.Attempt{})
}

func (p *pinnedV3) dialPath(ctx context.Context, h *v3Handle) (peer.V3BrokerStream, error) {
	var zero peer.V3BrokerStream
	if p.driver.role != engine.V3Dial {
		return zero, errV3Association
	}
	a, err := p.launch(ctx, h, v3Dial)
	if err != nil {
		return zero, err
	}
	defer a.done()
	handoff, err := a.establish(ctx)
	if err != nil {
		_ = p.driver.endpoint.Close()
		return zero, err
	}
	return handoff.open()
}

// One installation before one literal kick. Reserve the shared
// writer first so no new COOKIE for this fresh secret can have
// reached the peer before TakeKick. An unsuccessful check is final.
func (l *pinPathsV3) admit(ctx context.Context, p *pinnedV3, h *v3Handle) (udppath.BrokerSlot, error) {
	var zero udppath.BrokerSlot
	start := time.Now()
	if !l.owns(p) {
		return zero, errV3Association
	}
	a, err := p.launch(ctx, h, v3Listen)
	if err != nil {
		return zero, err
	}
	defer a.done()
	m, err := a.invitation()
	if err != nil {
		return zero, err
	}
	return l.kick(ctx, a, m, start)
}

// Hold the unpublished path only until the final authority decision.
func (a *pinLaunchV3) establish(ctx context.Context) (pinHandoffV3, error) {
	m, err := a.invitation()
	if err != nil {
		return pinHandoffV3{}, err
	}
	if m.Attempt != (invitation.Attempt{}) {
		return pinHandoffV3{}, errV3Association
	}
	return a.dialTo(ctx, m)
}
