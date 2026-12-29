//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/pkg/attest"
)

// One local preparation shared with invitation issuance. Retirement
// joins this job. Never enter peer or store code under the broker lock.
type pinRoutePrep struct {
	redacted
	p     *pinned
	trust *pinAuthority
	held  peer.V3BrokerRelease
	id    [32]byte
	spent bool // this exact request committed its create
}

// A standing successor can wait for a contended preparation without
// allocating another one or using a broker writer while waiting.
func (p *pinned) leavePreparation() {
	p.entering = false
	if p.entryDone != nil {
		close(p.entryDone)
		p.entryDone = nil
	}
}

func (p *pinned) reserveRoute() (*pinRoutePrep, error) {
	p.owner.c.mu.Lock()
	defer p.owner.c.mu.Unlock()
	return p.reserveRouteLocked()
}

func (p *pinned) reserveRouteLocked() (*pinRoutePrep, error) {
	o := p.owner
	a, err := p.authorityLocked()
	if err != nil {
		return nil, err
	}
	if p.entering || p.run == nil || !o.running || o.results == nil {
		return nil, errFlight
	}
	if err := o.routeCapacity(); err != nil {
		return nil, err
	}
	p.entering = true
	p.jobs.Add(1)
	p.preparing = &pinRoutePrep{p: p, trust: a, id: o.service}
	return p.preparing, nil
}

func (r *pinRoutePrep) checkLocked() error {
	p := r.p
	if p.preparing != r || !p.entering {
		return errFlight
	}
	a, err := p.authorityLocked()
	if err != nil {
		return err
	}
	if a != r.trust || p.owner.service != r.id {
		return errTrust
	}
	return p.owner.routeCapacity()
}

func (r *pinRoutePrep) finish() {
	p := r.p
	p.owner.c.mu.Lock()
	defer p.owner.c.mu.Unlock()
	if p.preparing == r {
		r.held.Discard()
		p.preparing = nil
		p.leavePreparation()
		p.jobs.Done()
	}
}

// Selection alone allocates no handle or operation, even on a
// preapproved deployment. Recheck after waiting on the peer owner.
func (p *pinned) selectRoute(
	ctx context.Context, peers peer.V3BrokerPeers,
	expected attest.PublicIdentity, target engine.V3BrokerTarget,
) (peer.V3BrokerRoute, error) {
	var zero peer.V3BrokerRoute
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if target.Role != p.driver.role {
		return zero, errTrust
	}
	r, err := p.reserveRoute()
	if err != nil {
		return zero, err
	}
	defer r.finish()
	a := r.trust
	choice, err := peers.SelectBrokerRoute(ctx, expected, target, a.auth, a.channel, r.id)
	if err != nil {
		return zero, err
	}
	p.owner.c.mu.Lock()
	err = r.checkLocked()
	p.owner.c.mu.Unlock()
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		choice.Close()
		return zero, err
	}
	return choice, nil
}

func (p *pinned) prepareRoute(
	order peer.V3BrokerRouteOrder,
) (*pinRoutePrep, error) {
	return p.prepareFor(order, nil)
}

func (p *pinned) prepareFor(
	order peer.V3BrokerRouteOrder, seat *pinStandingSeat,
) (*pinRoutePrep, error) {
	defer order.Discard()
	r, err := seat.reserve(p)
	if err != nil {
		return nil, err
	}
	a := r.trust
	r.held, err = order.Prepare(a.auth, a.channel, r.id)
	if err != nil {
		r.finish()
		return nil, err
	}
	return r, nil
}

// A successful caller owns the short-lived RID, must clear it and
// must keep the preparation reserved until handoff finishes.
func (r *pinRoutePrep) take() (peer.V3BrokerRID, error) {
	var zero peer.V3BrokerRID
	c := r.p.owner.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.p.preparing != r {
		return zero, errFlight
	}
	defer r.held.Discard()
	if err := r.checkLocked(); err != nil {
		return zero, err
	}
	a := r.trust
	use, err := r.held.Take(a.auth, a.channel, r.id)
	if err != nil {
		return zero, err
	}
	at, err := use.Life.Decide(a.auth, a.channel, r.id)
	if err == nil && !c.limits.live(c.start, c.active, at) {
		err = errExpired
	}
	if err != nil {
		clear(use.RID[:])
		return zero, err
	}
	return use, nil
}
