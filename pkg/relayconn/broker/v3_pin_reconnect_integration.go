//go:build kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/peer"
)

// A caller-side report. Keep withdrawal settlement separate from peer
// failures, and never let a retry decision grant a second use of a dial
// socket or a second registration on the channel.
type pinReconnectV3 struct {
	v3Redacted
	chat   peer.V3TestBrokerChat
	retry  peer.V3TestBrokerRetry
	handle *v3Handle
	err    error
}

type pinReconnectDialV3 struct {
	v3Redacted
	p      *pinnedV3
	h      *v3Handle
	launch *pinLaunchV3
	spent  bool
}

// One dedicated, previously authenticated channel. The peer claims the
// exact interrupted ID before asking for a service operation. Its
// original discovery cutoff binds the order, the match and RFC008.
func (p *pinnedV3) reconnectDial(
	ctx context.Context, route peer.V3TestBrokerRoute, local peer.V3TestBrokerPeers,
	previous peer.V3TestBrokerChat, deny bool, verify peer.V3TestBrokerVerifier,
) pinReconnectV3 {
	var result pinReconnectV3
	if p == nil || p.owner.role != v3Dial {
		result.err = errV3Association
		return result
	}
	d := &pinReconnectDialV3{p: p}
	result.chat, result.retry, result.err = route.DialInterrupted(
		ctx, local, previous, deny, verify, d.register,
	)
	result.handle = d.h
	if err := d.release(ctx); err != nil {
		result.err = errors.Join(result.err, err)
	}
	return result
}

func (d *pinReconnectDialV3) register(
	ctx context.Context, order peer.V3TestBrokerRouteOrder,
) (peer.V3TestBrokerPairPath, peer.V3TestBrokerOpen, error) {
	var zero peer.V3TestBrokerPairPath
	p := d.p
	prep, err := p.prepareRoute(order)
	if err != nil {
		return zero, nil, err
	}
	h, err := p.registerPrepared(ctx, prep, nil, nil)
	d.spent = prep.spent
	prep.finish()
	if err != nil {
		return zero, nil, err
	}
	d.h = h
	if err := p.await(ctx, h, false); err != nil {
		return zero, nil, err
	}
	d.launch, err = p.launchPair(ctx, h, v3Dial)
	if err != nil {
		return zero, nil, err
	}
	return d.launch.pair.path, d.launch.openPair, nil
}

// The peer can reject the binding or lose authorization between launch
// and open. Always account for that branch outside the opener itself.
func (d *pinReconnectDialV3) release(caller context.Context) error {
	if d.launch != nil {
		d.launch.dropUnusedPair()
		return nil
	}
	if !d.spent {
		return nil
	}
	// Cleanup owns a bounded withdrawal, even after caller cancellation.
	// Leave the standalone settlement channel for its original observer.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(caller), time.Second)
	defer cancel()
	err := d.p.drain(ctx)
	closeErr := d.p.driver.endpoint.Close()
	d.p.close()
	return errors.Join(err, closeErr)
}
