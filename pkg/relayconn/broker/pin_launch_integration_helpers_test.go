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

func (p *pinned) launch(ctx context.Context, h *registrationHandle, side byte) (*pinLaunch, error) {
	return p.launchFor(ctx, h, side, invitation.Attempt{})
}

func (p *pinned) dialPath(ctx context.Context, h *registrationHandle) (peer.V3BrokerStream, error) {
	var zero peer.V3BrokerStream
	if p.driver.role != engine.V3Dial {
		return zero, errAssociation
	}
	a, err := p.launch(ctx, h, roleDial)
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
func (l *pinPaths) admit(ctx context.Context, p *pinned, h *registrationHandle) (udppath.BrokerSlot, error) {
	var zero udppath.BrokerSlot
	start := time.Now()
	if !l.owns(p) {
		return zero, errAssociation
	}
	a, err := p.launch(ctx, h, roleListen)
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
func (a *pinLaunch) establish(ctx context.Context) (pinHandoff, error) {
	m, err := a.invitation()
	if err != nil {
		return pinHandoff{}, err
	}
	if m.Attempt != (invitation.Attempt{}) {
		return pinHandoff{}, errAssociation
	}
	return a.dialTo(ctx, m)
}
