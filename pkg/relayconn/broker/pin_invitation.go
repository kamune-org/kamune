//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
)

// This capability never enters a registry, receipt or wire operation.
type pinOffer struct {
	redacted
	link invitation.V3BrokerLink
}

func (s *pinOffer) discard() {
	s.link.Discard()
	s.link = invitation.V3BrokerLink{}
}

func (p *pinned) authorityLocked() (*pinAuthority, error) {
	o := p.owner
	if err := o.check(); err != nil {
		return nil, err
	}
	if o.draining {
		return nil, errClosed
	}
	a, ok := o.c.binding.authority.(*pinAuthority)
	if !ok || a.channel != p.channel || o.route != p.driver.endpoint.route {
		return nil, errTrust
	}
	return a, nil
}

func (p *pinned) prepare(
	ctx context.Context, order engine.V3BrokerOrder, ticket invitation.Attempt,
) (intent, error) {
	o := p.owner
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	a, err := p.authorityLocked()
	if err != nil {
		return intent{}, err
	}
	if err := ctx.Err(); err != nil {
		return intent{}, err
	}
	if o.full() || o.role == roleDial && o.ids.create > 0 {
		return intent{}, errLimit
	}
	use, err := a.auth.Use(a.channel, o.service, order)
	if err != nil {
		return intent{}, err
	}
	r := &use.Request
	defer clear(r.RID[:])
	if err := o.check(); err != nil {
		use.Share.Discard()
		return intent{}, err
	}
	if ticket != (invitation.Attempt{}) && (ticket != r.Attempt || p.run == nil) {
		use.Share.Discard()
		return intent{}, errAssociation
	}
	req := intent{
		peerOrder: ticket,
		permit:    &permit{owner: o}, link: r.Clock, service: o.service,
		register: operation{
			kind: opRegister, role: o.role, use: useOnce,
			rid: routingID{value: r.RID}, instance: instanceID{value: r.Instance},
			created: r.Created, expiry: r.Expiry,
		},
	}
	if use.Dial {
		req.inviter = inviter{
			present:  true,
			expected: use.Expected,
			digest:   use.Inviter,
		}
	} else {
		req.offer = &pinOffer{link: use.Share}
	}
	req.permit.original = req
	return req, nil
}

func (p *pinned) startOrder(
	ctx context.Context, imported *engine.V3BrokerOrder, expiry uint64,
	ticket invitation.Attempt,
) (*registrationHandle, error) {
	c := p.owner.c
	c.mu.Lock()
	a, err := p.authorityLocked()
	if err == nil && p.entering {
		err = errFlight
	}
	if err == nil && p.owner.full() {
		err = errLimit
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
	var order engine.V3BrokerOrder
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
	var h *registrationHandle
	if run != nil {
		h, err = run.send(ctx, pinWork{register: &req})
	} else {
		h, err = p.begin(ctx, req)
	}
	// Even failure before the writer reservation burns this order.
	req.permit.original = intent{}
	clear(req.register.rid.value[:])
	if err != nil && req.offer != nil {
		req.offer.discard()
	}
	return h, err
}

// The exact live issuer handle is the only sharing authority. An
// approval to withdraw revokes sharing immediately. A lease ending
// before the delivery wait leaves only match correlation.
func (p *pinned) share(h *registrationHandle) (string, uint64, error) {
	return p.offer(h, true)
}

func (p *pinned) offer(
	h *registrationHandle, release bool,
) (string, uint64, error) {
	o := p.owner
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := p.authorityLocked(); err != nil {
		return "", 0, err
	}
	if h == nil || o.role != roleListen || o.results != nil &&
		(!o.tracks(h) || !h.report.published) {
		return "", 0, errAssociation
	}
	t := o.live[h.create]
	if t == nil || t.handle != h || t.change.closing {
		return "", 0, errAssociation
	}
	m := t.change
	r := m.reg
	check := func(now time.Time) error {
		if err := m.check(now); err != nil {
			o.finish(t, now, errUncertain, true)
			return err
		}
		if r.lease.IsZero() || r.offer == nil {
			return errLease
		}
		return nil
	}
	at := c.clock.Now()
	if err := check(at); err != nil {
		return "", 0, err
	}
	s, ok := r.offer.(*pinOffer)
	if !ok {
		return "", 0, errTrust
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
