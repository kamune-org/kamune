//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"net"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Local policy for one broker. Responses cannot override it.
type Client struct {
	socket            func(context.Context) (net.PacketConn, error)
	AllowPrivatePeers bool
}

// Keep only the post-adoption installation revision and local socket
// policy. Never retain a registration, invitation or broker channel.
type Route struct {
	redacted
	client Client
	origin engine.V3BrokerOrigin
}

var (
	ErrUncertain = errUncertain
	ErrSetup     = errors.New("broker setup failed")
	ErrBusy      = errors.New("broker busy")
	ErrQuota     = errors.New("broker quota reached")
	ErrMatch     = errors.New("broker match failed")
	ErrPath      = errors.New("broker path failed")
)

func (c Client) fresh(
	setup engine.V3BrokerSetup,
) (pinFreshDial, error) {
	remote, err := setup.Resolve()
	if err != nil {
		return pinFreshDial{}, err
	}
	cfg := addressConfig{AllowPrivatePeers: c.AllowPrivatePeers}
	policy, err := cfg.snapshot(remote, nil)
	if err != nil {
		return pinFreshDial{}, err
	}
	if c.socket == nil {
		c.socket = func(ctx context.Context) (net.PacketConn, error) {
			return new(net.ListenConfig).ListenPacket(ctx, "udp4", "0.0.0.0:0")
		}
	}
	return pinFreshDial{socket: c.socket, policy: policy}, nil
}

func (f pinFreshDial) driver(
	ctx context.Context, role engine.V3BrokerRole,
) (*pinDriver, error) {
	pc, err := f.socket(ctx)
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errSource
	}
	e, err := openEndpoint(pc, f.policy.broker, pause)
	if err != nil {
		return nil, errors.Join(err, pc.Close())
	}
	return &pinDriver{endpoint: e, policy: f.policy, role: role}, nil
}

func (f pinFreshDial) listener(
	ctx context.Context, setup engine.V3BrokerSetup, trial bool,
) (*pinned, *pinPaths, error) {
	d, err := f.driver(ctx, engine.V3Listen)
	if err != nil {
		return nil, nil, err
	}
	d.trial = trial
	p, question, err := d.connect(ctx, setup)
	if err != nil {
		question.Cancel()
		if cleanup := d.endpoint.Close(); cleanup != nil {
			return nil, nil, errors.Join(err, cleanup)
		}
		return nil, nil, err
	}
	var paths *pinPaths
	if err = p.automate(); err == nil {
		paths, err = p.listenPaths()
	}
	if err != nil {
		p.close()
		_ = d.endpoint.Close()
		return nil, nil, err
	}
	return p, paths, nil
}

func (p *pinned) origin() (engine.V3BrokerOrigin, error) {
	p.owner.c.mu.Lock()
	defer p.owner.c.mu.Unlock()
	a, err := p.authorityLocked()
	if err != nil {
		return engine.V3BrokerOrigin{}, err
	}
	return a.auth.Origin(), nil
}

func (p *pinned) failure(h *registrationHandle, err error) error {
	if err == nil || h == nil {
		return err
	}
	s, read := p.owner.status(h)
	if read == nil {
		if s.end.response == opMatched {
			return errors.Join(ErrPath, err)
		}
		if s.end.response == opRefused {
			switch s.end.reason {
			case unknown:
				return errors.Join(ErrUncertain, err)
			case busy, capacity:
				return errors.Join(ErrBusy, err)
			case rateQuota:
				return errors.Join(ErrQuota, err)
			}
		}
	}
	return errors.Join(ErrMatch, err)
}

// A listener publishes only the capability to ask the live lease for
// a share. The importer spends the approved preview bound to ctx.
func (c Client) Invite(
	ctx context.Context, app *peer.V3Application,
	target engine.V3BrokerTarget, deployment attest.PublicIdentity,
	expiry uint64, established func(), ready func(uint64, func() (string, error)),
) (peer.V3BrokerChat, Route, error) {
	var zero peer.V3BrokerChat
	var route Route
	if target.Automatic {
		return zero, route, errSource
	}
	route.client = c
	peers, services, verify := app.Broker()
	var empty attest.PublicIdentity
	if target.Role == engine.V3Dial {
		q, setup, order, err := peers.Redeem(
			ctx, target, deployment, empty, "", verify,
		)
		if err != nil {
			return zero, route, err
		}
		defer setup.Cancel()
		defer order.Close()
		f, err := c.fresh(setup)
		if err != nil {
			q.Cancel()
			return zero, route, errors.Join(ErrSetup, err)
		}
		d, err := f.driver(ctx, target.Role)
		if err != nil {
			q.Cancel()
			return zero, route, errors.Join(ErrSetup, err)
		}
		k, err := d.redeemOrder(ctx, q, setup, order)
		if err != nil {
			_ = d.endpoint.Close()
			return zero, route, errors.Join(ErrSetup, err)
		}
		defer k.p.close()
		defer k.cancel()
		route.origin, err = k.p.origin()
		if err != nil {
			return zero, route, err
		}
		chat, err := k.dial()
		return chat, route, k.p.failure(k.h, err)
	}
	if target.Role != engine.V3Listen || ready == nil {
		return zero, route, errAssociation
	}
	setup, err := services.Issue(ctx, target, deployment)
	if err != nil {
		return zero, route, err
	}
	defer setup.Cancel()
	f, err := c.fresh(setup)
	if err != nil {
		return zero, route, errors.Join(ErrSetup, err)
	}
	p, paths, err := f.listener(ctx, setup, false)
	if err != nil {
		return zero, route, errors.Join(ErrSetup, err)
	}
	defer func() { _ = paths.close(context.WithoutCancel(ctx)) }()
	// Ready commits the service pin. Register may still block or fail.
	if established != nil {
		established()
	}
	route.origin, err = p.origin()
	if err != nil {
		return zero, route, err
	}
	k, err := p.issueChat(ctx, peers, expiry, empty, verify)
	if err != nil {
		return zero, route, err
	}
	defer k.cancel()
	if err := p.await(ctx, k.h, true); err != nil {
		return zero, route, p.failure(k.h, err)
	}
	_, end, err := p.offer(k.h, false)
	if err != nil {
		return zero, route, err
	}
	ready(end, func() (string, error) {
		link, _, err := k.share()
		return link, err
	})
	chat, err := k.accept(paths)
	return chat, route, p.failure(k.h, err)
}

func (r Route) Resume(
	ctx context.Context, app *peer.V3Application,
	previous peer.V3BrokerChat, deny bool,
) (peer.V3BrokerChat, error) {
	return app.ResumeBroker(ctx, previous, r.origin, deny,
		r.client.listen, r.client.dial)
}

func (c Client) dial(
	ctx context.Context, setup engine.V3BrokerSetup,
	bind peer.V3BrokerBind, consume peer.V3BrokerConsume,
) error {
	f, err := c.fresh(setup)
	if err != nil {
		return errors.Join(ErrSetup, err)
	}
	return f.connect(ctx, setup, bind, consume)
}

// One authenticated registration per candidate. An accepted KCP path
// keeps the socket after the signaling reader and listener retire.
func (c Client) listen(
	ctx context.Context, setup engine.V3BrokerSetup,
	bind peer.V3BrokerBind, consume peer.V3BrokerConsume,
) error {
	return c.listenOnce(ctx, setup, bind, consume, true)
}

func (c Client) listenOnce(
	ctx context.Context, setup engine.V3BrokerSetup,
	bind peer.V3BrokerBind, consume peer.V3BrokerConsume, resume bool,
) (result error) {
	f, err := c.fresh(setup)
	if err != nil {
		return errors.Join(ErrSetup, err)
	}
	p, paths, err := f.listener(ctx, setup, true)
	if err != nil {
		//nolint:errorlint // A mixed failure must never trigger retry.
		if resume && err == peer.ErrBrokerTransient {
			return err
		}
		return errors.Join(ErrSetup, err)
	}
	defer func() {
		cleanup := paths.close(context.WithoutCancel(ctx))
		if cleanup != nil && result != nil {
			result = errors.Join(result, cleanup)
		}
	}()
	order, err := p.dialOrder(bind)
	if err != nil {
		return err
	}
	h, err := p.registerRoute(ctx, order)
	if err != nil {
		return err
	}
	if err = p.await(ctx, h, false); err != nil {
		//nolint:errorlint // Only a definitive registration refusal.
		if resume && err == errDenied && ctx.Err() == nil {
			s, read := p.owner.status(h)
			_, live := p.serviceID()
			if read == nil && live == nil && retryRegister(s) {
				return peer.ErrBrokerTransient
			}
		}
		return p.failure(h, err)
	}
	a, err := p.launchPair(ctx, h, roleListen)
	if err != nil {
		return err
	}
	defer a.dropUnusedPair()
	err = consume(a.pair.path, a.openPair)
	if !resume {
		return p.failure(h, err)
	}
	return err
}
