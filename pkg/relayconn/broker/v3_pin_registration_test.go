//go:build kamune_v3_integration

package broker

import (
	"context"

	"github.com/kamune-org/kamune/internal/peer"
)

// One explicit paired registration. The order already captures the
// original caller's cancellation and deadline. Do not borrow a caller
// context for a shared registration scheduler or a withdrawal.
func (p *pinnedV3) registerRoute(caller context.Context, order peer.V3TestBrokerRouteOrder) (*v3Handle, error) {
	prep, err := p.prepareRoute(order)
	if err != nil {
		return nil, err
	}
	defer prep.finish()
	use, err := prep.take()
	if err != nil {
		return nil, err
	}
	a := prep.trust
	o := p.owner
	watch := use.Life.Watch()
	path := &pinRoutePathV3{
		order: use.Path, watch: watch, grant: p.grant.Done(),
		endpoint: p.driver.endpoint,
	}
	if o.role == v3Listen {
		path.paths, err = p.listenPaths()
		if err != nil {
			clear(use.RID[:])
			return nil, err
		}
	}
	g := &v3RouteGuard{
		authority: a, watch: watch, path: path, stop: make(chan struct{}),
		permit: &v3Permit{owner: o},
	}
	req := v3Intent{
		permit: g.permit, pair: g, service: prep.id,
		register: v3Operation{
			kind: v3Register, role: a.role(), use: v3Reuse,
			rid: v3RID{value: use.RID},
		},
	}
	clear(use.RID[:])
	req.permit.original = req
	defer func() {
		clear(req.register.rid.value[:])
		req.permit.original = v3Intent{}
	}()
	// The send can stop earlier. Its caller cannot extend the order.
	ctx, cancel := context.WithCancel(caller)
	defer cancel()
	o.c.mu.Lock()
	err = prep.checkLocked()
	if err == nil {
		select {
		case p.run.watches <- struct{}{}:
			p.jobs.Go(func() { p.watchRoute(g, watch, cancel) })
		default:
			err = errV3Limit
		}
	}
	o.c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	h, err := p.run.send(ctx, pinWorkV3{register: &req})
	if err != nil {
		o.c.mu.Lock()
		g.release()
		o.c.mu.Unlock()
	}
	return h, err
}

// One waiter per bounded registration, including the first writer
// wait. A release can race this wake. Only the exact owner may act.
// Always recheck synchronously in the channel and result transitions.
func (p *pinnedV3) watchRoute(
	g *v3RouteGuard, watch peer.V3TestBrokerRouteWatch, cancel context.CancelFunc,
) {
	defer func() { <-p.run.watches }()
	lost := watch.Wait(g.stop)
	cancel()
	if !lost {
		return
	}
	o := p.owner
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	h := g.handle
	if h == nil || h.pair != g {
		return
	}
	now, err := o.current()
	if err != nil {
		return
	}
	if t := o.live[h.create]; t != nil && t.handle == h {
		o.lostRoute(t, now)
	} else if o.abandon(h) {
		h.report.canceled = true
	}
}
