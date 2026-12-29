package broker

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type ownerPeer struct {
	registryPeer
	owner *clientOwner
}

func own(t testing.TB, p registryPeer, role byte) ownerPeer {
	t.Helper()
	c := p.client.ch
	service, err := testDeployment(t).Identity().BrokerServiceID()
	a := require.New(t)
	a.NoError(err)
	o, err := c.own(role, service, addrPolicy(t, false))
	a.NoError(err)
	o.loss, o.renewal = 0, 0
	t.Cleanup(o.close)
	return ownerPeer{p, o}
}

func ownerPair(t testing.TB, r *registry, clock *testClock) (ownerPeer, ownerPeer) {
	t.Helper()
	l, d := deliveryPair(t, r, clock)
	return own(t, l, roleListen), own(t, d, roleDial)
}

func (p ownerPeer) intent(t testing.TB, reg operation) intent {
	t.Helper()
	reg.opTuple = opTuple{}
	req := intent{
		permit:   &permit{owner: p.owner},
		register: reg, link: linkFor(t, reg), service: p.owner.service,
	}
	req.permit.original = req
	return req
}

func (p ownerPeer) send(t testing.TB, packet recordHandoff) serviceReplies {
	t.Helper()
	a := require.New(t)
	a.Equal(p.owner.route, packet.route)
	a.NotEmpty(packet.wire)
	c := p.service.ch
	replies, err := p.r.receive(c, c.route, packet.wire)
	a.NoError(err)
	return replies
}

func (p ownerPeer) start(t testing.TB, reg operation) (*registrationHandle, serviceReplies) {
	t.Helper()
	h, packet, err := p.owner.begin(p.intent(t, reg))
	require.New(t).NoError(err)
	return h, p.send(t, packet)
}

func (p ownerPeer) packet(t testing.TB, reply serviceReply) []byte {
	t.Helper()
	a := require.New(t)
	a.Same(p.service.ch, reply.channel)
	out, err := p.r.seal(reply)
	a.NoError(err)
	a.Equal(p.service.ch.route, out.route)
	return out.wire
}

func (p ownerPeer) accept(t testing.TB, reply serviceReply) channelEvent {
	t.Helper()
	e, err := p.owner.receive(p.owner.route, p.packet(t, reply))
	require.New(t).NoError(err)
	return e
}

func (p ownerPeer) tick(t testing.TB) serviceReplies {
	t.Helper()
	packet, next, err := p.owner.step()
	a := require.New(t)
	a.NoError(err)
	a.Zero(next)
	return p.send(t, packet)
}

func (p ownerPeer) ack(t testing.TB, e channelEvent) {
	t.Helper()
	a := require.New(t)
	packet, err := p.owner.acknowledge(e.ack)
	a.NoError(err)
	a.Zero(p.send(t, packet))
	_, err = p.owner.acknowledge(e.ack)
	a.ErrorIs(err, errAssociation)
}

func testListener(i int) operation {
	reg := testRegister(1, roleListen, useReusable)
	binary.BigEndian.PutUint64(reg.rid.value[:8], uint64(i))
	return reg
}

func TestOwnerLostResponses(t *testing.T) {
	for _, what := range []string{"registered", "refused", "refreshed", "withdrawn", "matched"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			r, now := testRegistry(t, registryCaps())
			l, d := ownerPair(t, r, now)
			op := testListener(1)
			if what == "refused" {
				_, first := l.start(t, op)
				l.accept(t, first.sender)
			}
			h, initial := l.start(t, op)
			lost := initial.sender
			switch what {
			case "refreshed":
				l.accept(t, initial.sender)
				now.move(30 * time.Second)
				lost = l.tick(t).sender
			case "withdrawn":
				l.accept(t, initial.sender)
				a.NoError(l.owner.cancel(h))
				a.ErrorIs(h.cause, context.Canceled)
				lost = l.tick(t).sender
			case "matched":
				r.discard(initial.sender)
				op.role = roleDial
				_, match := d.start(t, op)
				d.ack(t, d.accept(t, match.sender))
				lost = match.waiting
			}
			initialWire := l.packet(t, lost)
			start := now.Now()
			for i := range 64 {
				other, replies := l.start(t, testListener(i+2))
				grant := l.accept(t, replies.sender)
				a.Same(other, grant.handle)
				a.EqualValues(opRegistered, grant.response.kind)
			}
			_, err := l.owner.receive(l.owner.route, initialWire)
			a.ErrorIs(err, errReplay)
			now.move(250 * time.Millisecond)
			before := r.history.count
			retry := l.tick(t).sender
			a.Equal(lost.result, retry.result)
			a.Equal(before, r.history.count)
			copyWire := l.packet(t, retry)
			a.NotEqual(initialWire, copyWire)
			event, err := l.owner.receive(l.owner.route, copyWire)
			a.NoError(err)
			a.Same(h, event.handle)
			a.Equal(lost.result.body, event.response)
			switch what {
			case "matched":
				a.Equal(now.Now(), event.delivery.accepted)
				l.ack(t, event)
				a.Empty(r.retries)
				a.Len(r.matches, 1)
			case "refused":
				a.EqualValues(busy, event.decision.reason)
				a.Equal(250*time.Millisecond, event.decision.after)
				a.ErrorIs(<-h.settled, errDenied)
			case "withdrawn":
				a.NoError(<-h.settled)
				a.Nil(r.waiting[op.rid])
			default:
				a.Equal(start.Add(time.Minute), l.owner.live[h.create].change.reg.lease)
				a.Equal(start.Add(time.Minute), r.waiting[op.rid].lease.end)
			}
		})
	}
}

func TestOwnerStaleRenewalBeforeMatch(t *testing.T) {
	a := require.New(t)
	cfg := registryCaps()
	cfg.lease.interval = 20 * time.Second
	r, now := testRegistry(t, cfg)
	l, d := ownerPair(t, r, now)
	reg := testRegister(1, roleListen, useOnce)
	h, initial := l.start(t, reg)
	grant := l.accept(t, initial.sender)
	now.move(19 * time.Second)
	renew, _, err := l.owner.step()
	a.NoError(err)
	dial := redeem(reg, grant.response, 1)
	dh, match := d.start(t, dial)
	late := l.packet(t, match.waiting)
	winner := d.accept(t, match.sender)
	a.Same(dh, winner.handle)
	d.ack(t, winner)
	stale := l.accept(t, l.send(t, renew).sender)
	a.Same(h, stale.handle)
	a.EqualValues(stale, stale.decision.reason)
	a.Zero(l.owner.live[h.create].change.reg.lease)
	now.move(2 * time.Second)
	event, err := l.owner.receive(l.owner.route, late)
	a.NoError(err)
	a.Same(h, event.handle)
	a.Equal(now.Now(), event.delivery.accepted)
	a.Equal(winner.response.match, event.response.match)
	a.Equal(grant.response.instance, event.response.instance)
	l.ack(t, event)
	a.Empty(r.retries)
	a.Empty(l.owner.live)
	a.NoError(<-h.settled)
}

func TestOwnerAuthority(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l, d := deliveryPair(t, r, now)
	c := l.client.ch
	alias := l.client
	id := c.binding.service
	policy := addrPolicy(t, false)
	_, err := l.service.ch.own(roleListen, id, policy)
	a.ErrorIs(err, errTrust)
	_, err = c.own(roleListen, [32]byte{}, policy)
	a.ErrorIs(err, errTrust)
	_, err = c.own(3, id, policy)
	a.ErrorIs(err, errSource)
	_, err = c.own(roleListen, id, addressPolicy{})
	a.ErrorIs(err, errSource)

	o, err := c.own(roleListen, id, policy)
	a.NoError(err)
	_, err = alias.ch.own(roleListen, id, policy)
	a.ErrorIs(err, errTrust)
	_, err = alias.seal(c.route, []byte{1})
	a.ErrorIs(err, errClosed)
	_, err = alias.open(c.route, []byte{1})
	a.ErrorIs(err, errClosed)
	_, err = alias.openReply(c.route, []byte{1}, nil)
	a.ErrorIs(err, errClosed)
	p := ownerPeer{l, o}
	intent := p.intent(t, testListener(1))
	bad := intent
	bad.service[0]++
	_, _, err = o.begin(bad)
	a.ErrorIs(err, errTrust)
	bad = intent
	bad.register.role = roleDial
	_, _, err = o.begin(bad)
	a.ErrorIs(err, errTrust)
	bad = intent
	bad.register.create = 9
	_, _, err = o.begin(bad)
	a.ErrorIs(err, errOperation)
	a.Zero(o.ids)

	h, first := p.start(t, testListener(1))
	a.ErrorIs(o.cancel(&registrationHandle{create: h.create}), errAssociation)
	a.ErrorIs(o.cancel(nil), errAssociation)
	raw := p.packet(t, first.sender)
	route := o.route
	route.socket++
	_, err = o.receive(route, raw)
	a.ErrorIs(err, errSource)
	a.Zero(c.rx)
	changed := *o
	_, err = changed.receive(c.route, raw)
	a.ErrorIs(err, errClosed)
	c.binding.service[0]++
	_, err = o.receive(c.route, raw)
	a.ErrorIs(err, errTrust)
	a.Nil(c.keys)
	a.ErrorIs(<-h.settled, errUncertain)
	_, err = c.own(roleListen, id, policy)
	a.ErrorIs(err, errTrust)
	dial := own(t, d, roleDial)
	req := dial.intent(t, testRegister(1, roleDial, useReusable))
	dh, _, err := dial.owner.begin(req)
	a.NoError(err)
	_, _, err = dial.owner.begin(req)
	a.ErrorIs(err, errTrust)
	a.ErrorIs(dial.owner.cancel(dh), errUncertain)
	_, _, err = dial.owner.begin(dial.intent(t, req.register))
	a.ErrorIs(err, errLimit)
}

func TestOwnerLastRecord(t *testing.T) {
	for _, direction := range []string{"inbound", "outbound"} {
		t.Run(direction, func(t *testing.T) {
			a := require.New(t)
			r, now := testRegistry(t, registryCaps())
			l, d := ownerPair(t, r, now)
			c := l.client.ch
			if direction == "outbound" {
				c.limits.records = 1
				h, packet, err := l.owner.begin(l.intent(t, testListener(1)))
				a.ErrorIs(err, errClosed)
				a.Nil(h)
				a.Zero(packet)
				a.EqualValues(1, c.tx.records)
			} else {
				reg := testListener(1)
				h, grant := l.start(t, reg)
				r.discard(grant.sender)
				reg.role = roleDial
				_, match := d.start(t, reg)
				r.discard(match.sender)
				c.limits.bytes = uint64(len(operationBytes(t, match.waiting.result.body, useReusable)))
				e, err := l.owner.receive(c.route, l.packet(t, match.waiting))
				a.ErrorIs(err, errClosed)
				a.Zero(e)
				a.ErrorIs(<-h.settled, errUncertain)
			}
			a.Empty(l.owner.live)
			a.Empty(l.owner.late)
			a.Nil(c.keys)
		})
	}
}

func TestOwnerLeaseEndsDuringSeal(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l, _ := ownerPair(t, r, now)
	h, grant := l.start(t, testListener(1))
	l.accept(t, grant.sender)
	c := l.client.ch
	active := c.active
	end := active.Add(time.Minute)
	// Initial owner check, timer sample, then pre- and post-seal.
	n := 0
	now.source = func() time.Time {
		n++
		if n < 4 {
			return end.Add(-1)
		}
		return end
	}
	packet, _, err := l.owner.step()
	a.NoError(err)
	a.Zero(packet)
	a.Equal(active, c.active)
	a.EqualValues(2, c.tx.records)
	a.NotNil(c.keys)
	reg := l.owner.live[h.create].change.reg
	a.Zero(reg.lease)
	a.Equal(end.Add(matchWait), reg.wait)
}
