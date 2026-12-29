//go:build kamune_v3_integration

package broker

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/pkg/attest"
)

// This capability never enters a registry, receipt or wire operation.
type pinOfferV3 struct {
	v3Redacted
	link invitation.V3TestBrokerLink
}

func (s *pinOfferV3) discard() {
	s.link.Discard()
	s.link = invitation.V3TestBrokerLink{}
}

func (p *pinnedV3) authorityLocked() (*pinAuthorityV3, error) {
	o := p.owner
	if err := o.check(); err != nil {
		return nil, err
	}
	if o.draining {
		return nil, errV3Closed
	}
	a, ok := o.c.binding.authority.(*pinAuthorityV3)
	if !ok || a.channel != p.channel || o.route != p.driver.endpoint.route {
		return nil, errV3Trust
	}
	return a, nil
}

// Generation is explicitly requested. Do not hold a protocol lock
// over the random source. Check the channel again before deriving.
func (p *pinnedV3) invite(ctx context.Context, expiry uint64) (*v3Handle, error) {
	return p.startOrder(ctx, nil, expiry, invitation.Attempt{})
}

// Parse and check known conflicts before Probe. A one-time dial is
// neither a pool attempt nor paired rediscovery. Its match wait starts
// on first Register. The imported window also covers setup.
func (d *pinDriverV3) redeem(
	ctx context.Context, b engine.V3TestBrokers, goal engine.V3TestBrokerTarget,
	deployment, peer attest.PublicIdentity, text string,
) (*pinnedV3, *v3Handle, error) {
	return d.redeemOn(ctx, b, goal, deployment, peer, text, false)
}

func (d *pinDriverV3) redeemOn(
	ctx context.Context, b engine.V3TestBrokers, goal engine.V3TestBrokerTarget,
	deployment, peer attest.PublicIdentity, text string, automatic bool,
) (*pinnedV3, *v3Handle, error) {
	if d.role != engine.V3TestDial || goal.Role != d.role {
		return nil, nil, errV3Trust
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

func (p *pinnedV3) prepare(ctx context.Context, order engine.V3TestBrokerOrder, ticket invitation.Attempt) (v3Intent, error) {
	o := p.owner
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	a, err := p.authorityLocked()
	if err != nil {
		return v3Intent{}, err
	}
	if err := ctx.Err(); err != nil {
		return v3Intent{}, err
	}
	if o.full() || o.role == v3Dial && o.ids.create > 0 {
		return v3Intent{}, errV3Limit
	}
	use, err := a.auth.Use(a.channel, o.service, order)
	if err != nil {
		return v3Intent{}, err
	}
	r := &use.Request
	defer clear(r.RID[:])
	if err := o.check(); err != nil {
		use.Share.Discard()
		return v3Intent{}, err
	}
	if ticket != (invitation.Attempt{}) && (ticket != r.Attempt || p.run == nil) {
		use.Share.Discard()
		return v3Intent{}, errV3Association
	}
	req := v3Intent{
		peerOrder: ticket,
		permit:    &v3Permit{owner: o}, link: r.Clock, service: o.service,
		register: v3Operation{
			kind: v3Register, role: o.role, use: v3Once,
			rid: v3RID{value: r.RID}, instance: v3Instance{value: r.Instance},
			created: r.Created, expiry: r.Expiry,
		},
	}
	if use.Dial {
		req.inviter = v3Inviter{present: true, expected: use.Expected, digest: use.Inviter}
	} else {
		req.offer = &pinOfferV3{link: use.Share}
	}
	req.permit.original = req
	return req, nil
}

func (p *pinnedV3) consume(ctx context.Context, order engine.V3TestBrokerOrder) (*v3Handle, error) {
	return p.startOrder(ctx, &order, 0, invitation.Attempt{})
}

func (p *pinnedV3) startOrder(ctx context.Context, imported *engine.V3TestBrokerOrder, expiry uint64, ticket invitation.Attempt) (*v3Handle, error) {
	c := p.owner.c
	c.mu.Lock()
	a, err := p.authorityLocked()
	if err == nil && p.entering {
		err = errV3Flight
	}
	if err == nil && p.owner.full() {
		err = errV3Limit
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	p.entering = true
	p.jobs.Add(1)
	run, id := p.run, p.owner.service
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		p.leavePreparation()
		c.mu.Unlock()
		p.jobs.Done()
	}()
	var order engine.V3TestBrokerOrder
	if imported == nil {
		order, err = a.auth.Issue(a.channel, id, expiry)
		if err != nil {
			return nil, err
		}
		defer order.Close()
	} else {
		order = *imported
	}
	req, err := p.prepare(ctx, order, ticket)
	if err != nil {
		return nil, err
	}
	var h *v3Handle
	if run != nil {
		h, err = run.send(ctx, pinWorkV3{register: &req})
	} else {
		h, err = p.begin(ctx, req)
	}
	// Even failure before the writer reservation burns this order.
	req.permit.original = v3Intent{}
	clear(req.register.rid.value[:])
	if err != nil && req.offer != nil {
		req.offer.discard()
	}
	return h, err
}

// The exact live issuer handle is the only sharing authority. An
// approval to withdraw revokes sharing immediately. A lease ending
// before the delivery wait leaves only match correlation.
func (p *pinnedV3) share(h *v3Handle) (string, uint64, error) {
	return p.offer(h, true)
}

func (p *pinnedV3) offer(h *v3Handle, release bool) (string, uint64, error) {
	o := p.owner
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := p.authorityLocked(); err != nil {
		return "", 0, err
	}
	if h == nil || o.role != v3Listen || o.results != nil && (!o.tracks(h) || !h.report.published) {
		return "", 0, errV3Association
	}
	t := o.live[h.create]
	if t == nil || t.handle != h || t.change.closing {
		return "", 0, errV3Association
	}
	m := t.change
	r := m.reg
	check := func(now time.Time) error {
		if err := m.check(now); err != nil {
			o.finish(t, now, errV3Uncertain, true)
			return err
		}
		if r.lease.IsZero() || r.offer == nil {
			return errV3Lease
		}
		return nil
	}
	at := c.clock.Now()
	if err := check(at); err != nil {
		return "", 0, err
	}
	s, ok := r.offer.(*pinOfferV3)
	if !ok {
		return "", 0, errV3Trust
	}
	a := &r.assoc
	var text string
	if release {
		var err error
		text, err = s.link.Share(at, r.link, a.instance.value, a.expiry)
		if err != nil {
			return "", 0, err
		}
	}
	now, err := o.authorize(at, c.active)
	if err != nil {
		return "", 0, err
	}
	if err := check(now); err != nil {
		return "", 0, err
	}
	return text, a.expiry, nil
}
