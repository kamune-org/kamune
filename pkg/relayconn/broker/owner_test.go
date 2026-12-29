package broker

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type ownerPeerV3 struct {
	registryPeerV3
	owner *v3ClientOwner
}

func ownV3(t testing.TB, p registryPeerV3, role byte) ownerPeerV3 {
	t.Helper()
	c := p.client.ch
	service, err := deploymentV3(t).Identity().BrokerServiceID()
	a := require.New(t)
	a.NoError(err)
	o, err := c.own(role, service, addrPolicyV3(t, false))
	a.NoError(err)
	o.loss, o.renewal = 0, 0
	t.Cleanup(o.close)
	return ownerPeerV3{p, o}
}

func ownerPairV3(t testing.TB, r *v3Registry, clock *clockV3) (ownerPeerV3, ownerPeerV3) {
	t.Helper()
	l, d := deliveryPairV3(t, r, clock)
	return ownV3(t, l, v3Listen), ownV3(t, d, v3Dial)
}

func (p ownerPeerV3) intent(t testing.TB, reg v3Operation) v3Intent {
	t.Helper()
	reg.v3Tuple = v3Tuple{}
	req := v3Intent{
		permit:   &v3Permit{owner: p.owner},
		register: reg, link: linkForV3(t, reg), service: p.owner.service,
	}
	req.permit.original = req
	return req
}

func (p ownerPeerV3) send(t testing.TB, packet v3Handoff) v3Replies {
	t.Helper()
	a := require.New(t)
	a.Equal(p.owner.route, packet.route)
	a.NotEmpty(packet.wire)
	c := p.service.ch
	replies, err := p.r.receive(c, c.route, packet.wire)
	a.NoError(err)
	return replies
}

func (p ownerPeerV3) start(t testing.TB, reg v3Operation) (*v3Handle, v3Replies) {
	t.Helper()
	h, packet, err := p.owner.begin(p.intent(t, reg))
	require.New(t).NoError(err)
	return h, p.send(t, packet)
}

func (p ownerPeerV3) packet(t testing.TB, reply v3Reply) []byte {
	t.Helper()
	a := require.New(t)
	a.Same(p.service.ch, reply.channel)
	out, err := p.r.seal(reply)
	a.NoError(err)
	a.Equal(p.service.ch.route, out.route)
	return out.wire
}

func (p ownerPeerV3) accept(t testing.TB, reply v3Reply) v3Event {
	t.Helper()
	e, err := p.owner.receive(p.owner.route, p.packet(t, reply))
	require.New(t).NoError(err)
	return e
}

func (p ownerPeerV3) tick(t testing.TB) v3Replies {
	t.Helper()
	packet, next, err := p.owner.step()
	a := require.New(t)
	a.NoError(err)
	a.Zero(next)
	return p.send(t, packet)
}

func (p ownerPeerV3) ack(t testing.TB, e v3Event) {
	t.Helper()
	a := require.New(t)
	packet, err := p.owner.acknowledge(e.ack)
	a.NoError(err)
	a.Zero(p.send(t, packet))
	_, err = p.owner.acknowledge(e.ack)
	a.ErrorIs(err, errV3Association)
}

func listenerV3(i int) v3Operation {
	reg := registerV3(1, v3Listen, v3Reuse)
	binary.BigEndian.PutUint64(reg.rid.value[:8], uint64(i))
	return reg
}

func TestV3OwnerLostResponses(t *testing.T) {
	for _, what := range []string{"registered", "refused", "refreshed", "withdrawn", "matched"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			r, now := registryV3(t, registryCapsV3())
			l, d := ownerPairV3(t, r, now)
			op := listenerV3(1)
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
				op.role = v3Dial
				_, match := d.start(t, op)
				d.ack(t, d.accept(t, match.sender))
				lost = match.waiting
			}
			initialWire := l.packet(t, lost)
			start := now.Now()
			for i := range 64 {
				other, replies := l.start(t, listenerV3(i+2))
				grant := l.accept(t, replies.sender)
				a.Same(other, grant.handle)
				a.EqualValues(v3Registered, grant.response.kind)
			}
			_, err := l.owner.receive(l.owner.route, initialWire)
			a.ErrorIs(err, errV3Replay)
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
				a.EqualValues(v3Busy, event.decision.reason)
				a.Equal(250*time.Millisecond, event.decision.after)
				a.ErrorIs(<-h.settled, errV3Denied)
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

func TestV3OwnerStaleRenewalBeforeMatch(t *testing.T) {
	a := require.New(t)
	cfg := registryCapsV3()
	cfg.lease.interval = 20 * time.Second
	r, now := registryV3(t, cfg)
	l, d := ownerPairV3(t, r, now)
	reg := registerV3(1, v3Listen, v3Once)
	h, initial := l.start(t, reg)
	grant := l.accept(t, initial.sender)
	now.move(19 * time.Second)
	renew, _, err := l.owner.step()
	a.NoError(err)
	dial := redeemV3(reg, grant.response, 1)
	dh, match := d.start(t, dial)
	late := l.packet(t, match.waiting)
	winner := d.accept(t, match.sender)
	a.Same(dh, winner.handle)
	d.ack(t, winner)
	stale := l.accept(t, l.send(t, renew).sender)
	a.Same(h, stale.handle)
	a.EqualValues(v3Stale, stale.decision.reason)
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

func TestV3OwnerAuthority(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l, d := deliveryPairV3(t, r, now)
	c := l.client.ch
	alias := l.client
	id := c.binding.service
	policy := addrPolicyV3(t, false)
	_, err := l.service.ch.own(v3Listen, id, policy)
	a.ErrorIs(err, errV3Trust)
	_, err = c.own(v3Listen, [32]byte{}, policy)
	a.ErrorIs(err, errV3Trust)
	_, err = c.own(3, id, policy)
	a.ErrorIs(err, errV3Source)
	_, err = c.own(v3Listen, id, v3AddressPolicy{})
	a.ErrorIs(err, errV3Source)

	o, err := c.own(v3Listen, id, policy)
	a.NoError(err)
	_, err = alias.ch.own(v3Listen, id, policy)
	a.ErrorIs(err, errV3Trust)
	_, err = alias.seal(c.route, []byte{1})
	a.ErrorIs(err, errV3Closed)
	_, err = alias.open(c.route, []byte{1})
	a.ErrorIs(err, errV3Closed)
	_, err = alias.openReply(c.route, []byte{1}, nil)
	a.ErrorIs(err, errV3Closed)
	p := ownerPeerV3{l, o}
	intent := p.intent(t, listenerV3(1))
	bad := intent
	bad.service[0]++
	_, _, err = o.begin(bad)
	a.ErrorIs(err, errV3Trust)
	bad = intent
	bad.register.role = v3Dial
	_, _, err = o.begin(bad)
	a.ErrorIs(err, errV3Trust)
	bad = intent
	bad.register.create = 9
	_, _, err = o.begin(bad)
	a.ErrorIs(err, errV3Operation)
	a.Zero(o.ids)

	h, first := p.start(t, listenerV3(1))
	a.ErrorIs(o.cancel(&v3Handle{create: h.create}), errV3Association)
	a.ErrorIs(o.cancel(nil), errV3Association)
	raw := p.packet(t, first.sender)
	route := o.route
	route.socket++
	_, err = o.receive(route, raw)
	a.ErrorIs(err, errV3Source)
	a.Zero(c.rx)
	changed := *o
	_, err = changed.receive(c.route, raw)
	a.ErrorIs(err, errV3Closed)
	c.binding.service[0]++
	_, err = o.receive(c.route, raw)
	a.ErrorIs(err, errV3Trust)
	a.Nil(c.keys)
	a.ErrorIs(<-h.settled, errV3Uncertain)
	_, err = c.own(v3Listen, id, policy)
	a.ErrorIs(err, errV3Trust)
	dial := ownV3(t, d, v3Dial)
	req := dial.intent(t, registerV3(1, v3Dial, v3Reuse))
	dh, _, err := dial.owner.begin(req)
	a.NoError(err)
	_, _, err = dial.owner.begin(req)
	a.ErrorIs(err, errV3Trust)
	a.ErrorIs(dial.owner.cancel(dh), errV3Uncertain)
	_, _, err = dial.owner.begin(dial.intent(t, req.register))
	a.ErrorIs(err, errV3Limit)
}

func TestV3OwnerLastRecord(t *testing.T) {
	for _, direction := range []string{"inbound", "outbound"} {
		t.Run(direction, func(t *testing.T) {
			a := require.New(t)
			r, now := registryV3(t, registryCapsV3())
			l, d := ownerPairV3(t, r, now)
			c := l.client.ch
			if direction == "outbound" {
				c.limits.records = 1
				h, packet, err := l.owner.begin(l.intent(t, listenerV3(1)))
				a.ErrorIs(err, errV3Closed)
				a.Nil(h)
				a.Zero(packet)
				a.EqualValues(1, c.tx.records)
			} else {
				reg := listenerV3(1)
				h, grant := l.start(t, reg)
				r.discard(grant.sender)
				reg.role = v3Dial
				_, match := d.start(t, reg)
				r.discard(match.sender)
				c.limits.bytes = uint64(len(operationBytesV3(t, match.waiting.result.body, v3Reuse)))
				e, err := l.owner.receive(c.route, l.packet(t, match.waiting))
				a.ErrorIs(err, errV3Closed)
				a.Zero(e)
				a.ErrorIs(<-h.settled, errV3Uncertain)
			}
			a.Empty(l.owner.live)
			a.Empty(l.owner.late)
			a.Nil(c.keys)
		})
	}
}

func TestV3OwnerLeaseEndsDuringSeal(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l, _ := ownerPairV3(t, r, now)
	h, grant := l.start(t, listenerV3(1))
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
	a.Equal(end.Add(v3MatchWait), reg.wait)
}
