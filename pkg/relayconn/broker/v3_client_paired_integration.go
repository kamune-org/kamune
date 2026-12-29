//go:build kamune_v3_integration

package broker

import (
	"context"
	"errors"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

// One protected reusable registration for one explicit paired New.
// Keep only the authenticated origin and local policy for a later loss.
func (c V3TestClient) Paired(
	ctx context.Context, app *peer.V3TestApplication,
	r engine.V3TestRendezvous, deny bool,
) (peer.V3TestBrokerChat, V3TestRoute, error) {
	var zero peer.V3TestBrokerChat
	listen, err := app.PairedListener(r)
	if err != nil || c.AllowPrivatePeers != r.Endpoint.AllowPrivatePeers {
		return zero, V3TestRoute{}, errV3Association
	}
	connect := c.newDial
	if listen {
		connect = c.newListener
	}
	chat, origin, err := app.PairedBroker(ctx, r, deny, connect)
	if err != nil {
		return zero, V3TestRoute{}, err
	}
	return chat, V3TestRoute{client: c, origin: origin}, nil
}

func (c V3TestClient) newDial(
	ctx context.Context, setup engine.V3TestBrokerSetup,
	bind peer.V3TestBrokerBind, consume peer.V3TestBrokerConsume,
) (result error) {
	f, err := c.fresh(setup)
	if err != nil {
		return errors.Join(ErrV3Setup, err)
	}
	d, err := f.driver(ctx, engine.V3TestDial)
	if err != nil {
		return errors.Join(ErrV3Setup, err)
	}
	defer func() {
		if result != nil {
			_ = d.endpoint.Close()
		}
	}()
	d.trial = true
	p, question, err := d.connect(ctx, setup)
	if err != nil {
		question.Cancel()
		return errors.Join(ErrV3Setup, err)
	}
	defer p.close()
	if err := p.automate(); err != nil {
		return errors.Join(ErrV3Setup, err)
	}
	order, err := p.dialOrder(bind)
	if err != nil {
		return err
	}
	call := pinReconnectDialV3{p: p}
	path, open, err := call.register(ctx, order)
	if err == nil {
		err = consume(path, open)
	}
	err = p.failure(call.h, err)
	return errors.Join(err, call.release(ctx))
}

func (c V3TestClient) newListener(
	ctx context.Context, setup engine.V3TestBrokerSetup,
	bind peer.V3TestBrokerBind, consume peer.V3TestBrokerConsume,
) error {
	return c.listenOnce(ctx, setup, bind, consume, false)
}
