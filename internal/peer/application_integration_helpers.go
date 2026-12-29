//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/pkg/attest"
)

func (a *Application) Dial(
	ctx context.Context, addr string,
) (BrokerChat, error) {
	return applicationChat(a.relay.peers.owner.dialDirect(ctx, addr, a.direct()))
}

// Accept owns the one-shot test listener. Capture the order before
// waiting. Cancellation and owner shutdown both interrupt AcceptTCP.
func (a *Application) Accept(
	ctx context.Context, ln *net.TCPListener,
) (BrokerChat, error) {
	defer func() { _ = ln.Close() }()
	w, err := a.relay.peers.owner.waitDirect(ctx, a.tcp, a.direct())
	if err != nil {
		return BrokerChat{}, err
	}
	//nolint:contextcheck // Child of ctx also canceled by owner shutdown.
	stop := context.AfterFunc(w.setup.ctx, func() { _ = ln.Close() })
	defer stop()
	c, err := ln.AcceptTCP()
	if err != nil {
		return BrokerChat{}, errors.Join(err, w.cancel())
	}
	return applicationChat(w.accept(c, time.Now()))
}

func (a *Application) Invite(
	ctx context.Context, target engine.RelayTarget,
	deployment attest.PublicIdentity, expiry uint64,
) (string, Incoming, error) {
	link, ch, err := a.relay.invite(ctx, target, deployment,
		attest.PublicIdentity{}, expiry, a.verify, nil)
	return link, Incoming{ch}, err
}
