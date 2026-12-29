//go:build kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Local policy for one broker. The test harness can supply pre-bound
// kernel sockets. No match response can select the policy or factory.
type V3TestClient struct {
	Socket            func(context.Context) (net.PacketConn, error)
	AllowPrivatePeers bool
}

// Keep only the post-adoption installation revision and local socket
// policy. Never retain a registration, invitation or broker channel.
type V3TestRoute struct {
	v3Redacted
	client V3TestClient
	origin engine.V3TestBrokerOrigin
}

var (
	ErrV3Uncertain = errV3Uncertain
	ErrV3Setup     = errors.New("broker setup failed")
	ErrV3Busy      = errors.New("broker busy")
	ErrV3Quota     = errors.New("broker quota reached")
	ErrV3Match     = errors.New("broker match failed")
	ErrV3Path      = errors.New("broker path failed")
)

func (c V3TestClient) fresh(
	setup engine.V3TestBrokerSetup,
) (pinFreshDialV3, error) {
	if !testing.Testing() {
		return pinFreshDialV3{}, engine.ErrV3TestOnly
	}
	remote, err := setup.Resolve()
	if err != nil {
		return pinFreshDialV3{}, err
	}
	cfg := v3AddressConfig{AllowPrivatePeers: c.AllowPrivatePeers}
	policy, err := cfg.snapshot(remote, nil)
	if err != nil {
		return pinFreshDialV3{}, err
	}
	if c.Socket == nil {
		c.Socket = func(ctx context.Context) (net.PacketConn, error) {
			return new(net.ListenConfig).ListenPacket(ctx, "udp4", "0.0.0.0:0")
		}
	}
	return pinFreshDialV3{socket: c.Socket, policy: policy}, nil
}

func (f pinFreshDialV3) driver(
	ctx context.Context, role engine.V3TestBrokerRole,
) (*pinDriverV3, error) {
	pc, err := f.socket(ctx)
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errV3Source
	}
	e, err := openEndpointV3(pc, f.policy.broker, pauseV3)
	if err != nil {
		return nil, errors.Join(err, pc.Close())
	}
	return &pinDriverV3{endpoint: e, policy: f.policy, role: role}, nil
}

func (f pinFreshDialV3) listener(
	ctx context.Context, setup engine.V3TestBrokerSetup, trial bool,
) (*pinnedV3, *pinPathsV3, error) {
	d, err := f.driver(ctx, engine.V3TestListen)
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
	var paths *pinPathsV3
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

func (p *pinnedV3) origin() (engine.V3TestBrokerOrigin, error) {
	p.owner.c.mu.Lock()
	defer p.owner.c.mu.Unlock()
	a, err := p.authorityLocked()
	if err != nil {
		return engine.V3TestBrokerOrigin{}, err
	}
	return a.auth.Origin(), nil
}

func (p *pinnedV3) failure(h *v3Handle, err error) error {
	if err == nil || h == nil {
		return err
	}
	s, read := p.owner.status(h)
	if read == nil {
		if s.end.response == v3Matched {
			return errors.Join(ErrV3Path, err)
		}
		if s.end.response == v3Refused {
			switch s.end.reason {
			case v3Unknown:
				return errors.Join(ErrV3Uncertain, err)
			case v3Busy, v3Capacity:
				return errors.Join(ErrV3Busy, err)
			case v3Quota:
				return errors.Join(ErrV3Quota, err)
			}
		}
	}
	return errors.Join(ErrV3Match, err)
}

// A listener publishes only the capability to ask the live lease for
// a share. The importer spends the approved preview bound to ctx.
func (c V3TestClient) Invite(
	ctx context.Context, app *peer.V3TestApplication,
	target engine.V3TestBrokerTarget, deployment attest.PublicIdentity,
	expiry uint64, established func(), ready func(uint64, func() (string, error)),
) (peer.V3TestBrokerChat, V3TestRoute, error) {
	var zero peer.V3TestBrokerChat
	var route V3TestRoute
	if target.Automatic {
		return zero, route, errV3Source
	}
	route.client = c
	peers, services, verify := app.Broker()
	var empty attest.PublicIdentity
	if target.Role == engine.V3TestDial {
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
			return zero, route, errors.Join(ErrV3Setup, err)
		}
		d, err := f.driver(ctx, target.Role)
		if err != nil {
			q.Cancel()
			return zero, route, errors.Join(ErrV3Setup, err)
		}
		k, err := d.redeemOrder(ctx, q, setup, order)
		if err != nil {
			_ = d.endpoint.Close()
			return zero, route, errors.Join(ErrV3Setup, err)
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
	if target.Role != engine.V3TestListen || ready == nil {
		return zero, route, errV3Association
	}
	setup, err := services.Issue(ctx, target, deployment)
	if err != nil {
		return zero, route, err
	}
	defer setup.Cancel()
	f, err := c.fresh(setup)
	if err != nil {
		return zero, route, errors.Join(ErrV3Setup, err)
	}
	p, paths, err := f.listener(ctx, setup, false)
	if err != nil {
		return zero, route, errors.Join(ErrV3Setup, err)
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

func (r V3TestRoute) Resume(
	ctx context.Context, app *peer.V3TestApplication,
	previous peer.V3TestBrokerChat, deny bool,
) (peer.V3TestBrokerChat, error) {
	return app.ResumeBroker(ctx, previous, r.origin, deny,
		r.client.listen, r.client.dial)
}

func (c V3TestClient) dial(
	ctx context.Context, setup engine.V3TestBrokerSetup,
	bind peer.V3TestBrokerBind, consume peer.V3TestBrokerConsume,
) error {
	f, err := c.fresh(setup)
	if err != nil {
		return errors.Join(ErrV3Setup, err)
	}
	return f.connect(ctx, setup, bind, consume)
}

// One authenticated registration per candidate. An accepted KCP path
// keeps the socket after the signaling reader and listener retire.
func (c V3TestClient) listen(
	ctx context.Context, setup engine.V3TestBrokerSetup,
	bind peer.V3TestBrokerBind, consume peer.V3TestBrokerConsume,
) error {
	return c.listenOnce(ctx, setup, bind, consume, true)
}

func (c V3TestClient) listenOnce(
	ctx context.Context, setup engine.V3TestBrokerSetup,
	bind peer.V3TestBrokerBind, consume peer.V3TestBrokerConsume, resume bool,
) (result error) {
	f, err := c.fresh(setup)
	if err != nil {
		return errors.Join(ErrV3Setup, err)
	}
	p, paths, err := f.listener(ctx, setup, true)
	if err != nil {
		//nolint:errorlint // A mixed failure must never trigger retry.
		if resume && err == peer.ErrBrokerTransient {
			return err
		}
		return errors.Join(ErrV3Setup, err)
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
		if resume && err == errV3Denied && ctx.Err() == nil {
			s, read := p.owner.status(h)
			_, live := p.serviceID()
			if read == nil && live == nil && retryRegisterV3(s) {
				return peer.ErrBrokerTransient
			}
		}
		return p.failure(h, err)
	}
	a, err := p.launchPair(ctx, h, v3Listen)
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
