//go:build kamune_v3_integration

package broker

import (
	"context"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Generation is explicitly requested. Do not hold a protocol lock
// over the random source. Check the channel again before deriving.
func (p *pinned) invite(ctx context.Context, expiry uint64) (*registrationHandle, error) {
	return p.startOrder(ctx, nil, expiry, invitation.Attempt{})
}

func (p *pinned) consume(ctx context.Context, order engine.V3BrokerOrder) (*registrationHandle, error) {
	return p.startOrder(ctx, &order, 0, invitation.Attempt{})
}

// Parse and check known conflicts before Probe. A one-time dial is
// neither a pool attempt nor paired rediscovery. Its match wait starts
// on first Register. The imported window also covers setup.
func (d *pinDriver) redeem(
	ctx context.Context, b engine.V3Brokers, goal engine.V3BrokerTarget,
	deployment, peer attest.PublicIdentity, text string,
) (*pinned, *registrationHandle, error) {
	return d.redeemOn(ctx, b, goal, deployment, peer, text, false)
}

func (d *pinDriver) redeemOn(
	ctx context.Context, b engine.V3Brokers, goal engine.V3BrokerTarget,
	deployment, peer attest.PublicIdentity, text string, automatic bool,
) (*pinned, *registrationHandle, error) {
	if d.role != engine.V3Dial || goal.Role != d.role {
		return nil, nil, errTrust
	}
	setup, order, err := b.Redeem(ctx, goal, deployment, peer, text)
	if err != nil {
		return nil, nil, err
	}
	defer order.Close()
	p, q, err := d.connect(ctx, setup)
	if err != nil {
		q.Cancel()
		return nil, nil, err
	}
	if automatic {
		if err := p.automate(); err != nil {
			p.close()
			return nil, nil, err
		}
	}
	h, err := p.consume(ctx, order)
	if err != nil {
		p.close()
		return nil, nil, err
	}
	return p, h, nil
}
