//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/peer"
)

// One explicit paired registration. The order already captures the
// original caller's cancellation and deadline. Do not borrow a caller
// context for a shared registration scheduler or a withdrawal.
func (p *pinned) registerRoute(
	caller context.Context, order peer.V3BrokerRouteOrder,
) (*registrationHandle, error) {
	return p.registerForSeat(caller, order, nil)
}

func (p *pinned) registerForSeat(
	caller context.Context, order peer.V3BrokerRouteOrder, seat *pinStandingSeat,
) (*registrationHandle, error) {
	prep, err := p.prepareFor(order, seat)
	if err != nil {
		return nil, err
	}
	defer prep.finish()
	return p.registerPrepared(caller, prep, seat, nil)
}

func (p *pinned) registerPrepared(
	caller context.Context, prep *pinRoutePrep, seat *pinStandingSeat,
	transfer *pinStandingTransfer,
) (*registrationHandle, error) {
	use, err := prep.take()
	if err != nil {
		return nil, err
	}
	a := prep.trust
	o := p.owner
	watch := use.Life.Watch()
	path := &pinRoutePath{
		order: use.Path, watch: watch, grant: p.grant.Done(), seat: seat,
		endpoint: p.driver.endpoint,
	}
	if o.role == roleListen {
		path.paths, err = p.listenPaths()
		if err == nil {
			err = path.paths.registrations.claim(path)
		}
		if err != nil {
			clear(use.RID[:])
			return nil, err
		}
	} else if seat != nil {
		clear(use.RID[:])
		return nil, errAssociation
	}
	g := &routeGuard{
		authority: a, watch: watch, path: path, stop: make(chan struct{}),
		permit: &permit{owner: o},
	}
	req := intent{
		permit: g.permit, pair: g, service: prep.id,
		register: operation{
			kind: opRegister, role: a.role(), use: useReusable,
			rid: routingID{value: use.RID},
		},
	}
	clear(use.RID[:])
	req.permit.original = req
	defer func() {
		clear(req.register.rid.value[:])
		req.permit.original = intent{}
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
			err = errLimit
		}
	}
	o.c.mu.Unlock()
	if err != nil {
		path.releaseSingle()
		return nil, err
	}
	if transfer != nil {
		defer transfer.interrupt(ctx, cancel)()
	}
	h, err := p.run.send(ctx, pinWork{register: &req, transfer: transfer})
	// Only beginWrite can have consumed this exact permit. An
	// unpublished write can already own the dedicated dial socket.
	o.c.mu.Lock()
	prep.spent = req.permit.original == (intent{}) && o.ids.create != 0
	o.c.mu.Unlock()
	if err != nil {
		o.c.mu.Lock()
		g.release()
		o.c.mu.Unlock()
		// The route watcher can wake a blocked writer before the
		// synchronous eligibility check sees the same local loss.
		// Preserve both the send outcome and the local cause.
		if errors.Is(err, context.Canceled) {
			if cause := watch.CheckAt(time.Now()); cause != nil && !errors.Is(err, cause) {
				err = errors.Join(err, cause)
			}
		}
	}
	return h, err
}

// One waiter per bounded registration, including the first writer
// wait. A release can race this wake. Only the exact owner may act.
// Always recheck synchronously in the channel and result transitions.
func (p *pinned) watchRoute(
	g *routeGuard, watch peer.V3BrokerRouteWatch, cancel context.CancelFunc,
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
