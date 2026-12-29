package broker

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type registryPeer struct {
	r               *registry
	client, service recordState
}

func testRegistry(t testing.TB, limits registryLimits) (*registry, *testClock) {
	t.Helper()
	now := newTestClock()
	r, err := newRegistry(now, limits)
	require.New(t).NoError(err)
	return r, now
}

func joinRegistry(t testing.TB, r *registry, now *testClock, addr netip.AddrPort) registryPeer {
	t.Helper()
	route := wireRoute{local: addr, remote: serverAddr, socket: uint64(addr.Port())}
	client, service := recordsAt(t, route, addr, now)
	require.New(t).NoError(r.attach(service.ch))
	t.Cleanup(func() { r.detach(service.ch) })
	return registryPeer{r, client, service}
}

func (p registryPeer) request(t testing.TB, op operation) (serviceReplies, error) {
	t.Helper()
	raw := requestWire(t, p.client, op)
	return p.r.receive(p.service.ch, p.service.ch.route, raw)
}

func (p registryPeer) submit(t testing.TB, op operation) serviceReplies {
	t.Helper()
	got, err := p.request(t, op)
	require.New(t).NoError(err)
	return got
}

// Each recovery attempt needs a fresh protected record. No registry
// outcome can supply its own channel, route or response decoder.
func (p registryPeer) read(t testing.TB, reply serviceReply, use byte) operation {
	t.Helper()
	a := require.New(t)
	a.Same(p.service.ch, reply.channel)
	packet, err := p.r.seal(reply)
	a.NoError(err)
	a.Equal(p.service.ch.route, packet.route)
	body, err := p.client.open(p.client.ch.route, packet.wire)
	a.NoError(err)
	defer clear(body)
	got, err := decodeOperation(body, s2C, use)
	a.NoError(err)
	a.Equal(reply.result.body, got)
	return got
}

func (p registryPeer) single(t testing.TB, op operation, use byte) operation {
	t.Helper()
	replies := p.submit(t, op)
	require.New(t).Zero(replies.waiting)
	return p.read(t, replies.sender, use)
}

func testRegister(id uint64, role, use byte) operation {
	op := examples()[2].op
	if use == useOnce {
		op = examples()[role-1].op
	}
	op.create, op.operation, op.role = id, id, role
	return op
}

func redeem(listener, accepted operation, create uint64) operation {
	o := listener
	o.create, o.operation, o.role = create, create, roleDial
	o.instance, o.expiry = accepted.instance, accepted.expiry
	return o
}

func testAck(match operation) operation {
	return operation{kind: opAck, opTuple: match.opTuple, ref: match.ref, match: match.match}
}

func testMutation(kind byte, reg, ack operation, n uint64) operation {
	return operation{kind: kind, opTuple: opTuple{reg.create, n, n + 1000}, ref: ack.ref}
}

func TestRegistryInvitationRecovery(t *testing.T) {
	a := require.New(t)
	limits := registryCaps()
	limits.history.results = 1
	limits.lease.invitation = 90 * time.Second
	r, now := testRegistry(t, limits)
	l := joinRegistry(t, r, now, clientAddr)
	d := joinRegistry(t, r, now, otherAddr)
	start := now.Now()
	reg := testRegister(1, roleListen, useOnce)
	accepted := l.single(t, reg, useOnce)
	a.EqualValues(opRegistered, accepted.kind)
	a.Equal(reg.opTuple, accepted.opTuple)
	a.NotZero(accepted.ref)
	a.NotZero(accepted.instance)
	a.Equal(uint64(start.Unix()+90), accepted.expiry)
	a.EqualValues(60, accepted.lease)
	a.Equal(clientAddr, accepted.self)

	now.move(30 * time.Second)
	refresh := testMutation(opRefresh, reg, accepted, 2)
	renewed := l.single(t, refresh, useOnce)
	a.Equal(refresh.opTuple, renewed.opTuple)
	a.Equal(accepted.ref, renewed.ref)
	a.Equal(accepted.instance, renewed.instance)
	a.Equal(accepted.expiry, renewed.expiry)
	// Lose the original match on both sides, after the generic cache
	// has already evicted the listener's creation result.
	dial := redeem(reg, accepted, 1)
	lost := d.submit(t, dial)
	a.Empty(r.waiting)
	a.Empty(r.ips)
	a.Empty(r.networks)
	a.Equal(2, r.entries.Len())
	a.Len(r.matches, 1)
	a.Len(r.instances, 1)
	a.Zero(r.history.recent.Len())
	a.Equal(now.Now(), lost.sender.result.committed)
	a.Equal(lost.sender.result.committed, lost.waiting.result.committed)
	left := l.read(t, l.submit(t, reg).sender, useOnce)
	right := d.read(t, d.submit(t, dial).sender, useOnce)
	a.Equal(lost.waiting.result.body, left)
	a.Equal(lost.sender.result.body, right)
	a.EqualValues(opMatched, left.kind)
	a.EqualValues(opMatched, right.kind)
	a.Equal(left.match, right.match)
	a.NotZero(left.match)
	a.Equal(reg.opTuple, left.opTuple)
	a.Equal(dial.opTuple, right.opTuple)
	a.Equal(accepted.ref, left.ref)
	a.NotEqual(left.ref, right.ref)
	a.EqualValues(roleListen, left.role)
	a.EqualValues(roleDial, right.role)
	a.Equal(clientAddr, left.self)
	a.Equal(otherAddr, right.self)
	a.Equal(left.peer, right.self)
	a.Equal(right.peer, left.self)
	for _, m := range []operation{left, right} {
		a.Equal(accepted.instance, m.instance)
		a.Equal(accepted.expiry, m.expiry)
	}
	a.EqualValues(unknown, l.single(t, refresh, useOnce).reason)
	a.EqualValues(stale, l.single(t, testMutation(opWithdraw, reg, accepted, 3), useOnce).reason)
	changed := dial
	changed.created++
	_, err := d.request(t, changed)
	a.ErrorIs(err, errConflict)
	ls := r.byID[l.service.ch.id].slots[reg.create]
	ds := r.byID[d.service.ch.id].slots[dial.create]
	for _, field := range []string{"ref", "match", "tuple"} {
		bad := testAck(left)
		switch field {
		case "ref":
			bad.ref = right.ref
		case "match":
			bad.match.value[0] ^= 1
		case "tuple":
			bad.operation++
		}
		_, err := l.request(t, bad)
		a.ErrorIs(err, errAssociation)
	}
	a.False(ls.notice.acked)
	a.Zero(l.submit(t, testAck(left)))
	a.Zero(l.submit(t, testAck(left)))
	a.True(ls.notice.acked)
	a.False(ds.notice.acked)
	now.move(matchWait - 1)
	recovered := l.submit(t, reg)
	a.Equal(lost.waiting.result, recovered.sender.result)
	a.Zero(recovered.waiting)
	a.Equal(right, d.single(t, dial, useOnce))
	now.move(1)
	for _, tc := range []struct {
		peer registryPeer
		reg  operation
	}{{l, reg}, {d, dial}} {
		a.EqualValues(unknown, tc.peer.single(t, tc.reg, useOnce).reason)
	}
	a.Empty(r.refs)
	a.Empty(r.matches)
	a.Empty(r.instances)
	a.Zero(r.entries.Len())
	a.Equal("[redacted]", fmt.Sprintf("%#v", r))
	a.Equal("[redacted]", fmt.Sprintf("%#v", lost))
}

func TestRegistryReusable(t *testing.T) {
	for _, first := range []byte{roleListen, roleDial} {
		t.Run(fmt.Sprint(first), func(t *testing.T) {
			a := require.New(t)
			r, now := testRegistry(t, registryCaps())
			l := joinRegistry(t, r, now, clientAddr)
			d := joinRegistry(t, r, now, otherAddr)
			listener, dial := testRegister(1, roleListen, useReusable), testRegister(1, roleDial, useReusable)
			if first == roleDial {
				l, d = d, l
				listener, dial = dial, listener
			}
			reg := l.single(t, listener, useReusable)
			a.EqualValues(opRegistered, reg.kind)
			a.Zero(reg.instance)
			a.Zero(reg.expiry)
			held := r.waiting[listener.rid]
			out := d.submit(t, dial)
			left := l.read(t, out.waiting, useReusable)
			right := d.read(t, out.sender, useReusable)
			a.Equal(reg.ref, left.ref)
			a.Equal(left.match, right.match)
			a.Equal(listener.role, left.role)
			a.Equal(dial.role, right.role)
			a.Empty(r.waiting)
			// One channel retires. Only its own delivery is lost.
			r.detach(l.service.ch)
			r.detach(l.service.ch)
			a.Equal(1, r.matches[left.match])
			a.Equal(right, d.single(t, dial, useReusable))
			a.Nil(l.service.ch.keys)
			replacement := joinRegistry(t, r, now, l.client.ch.route.local)
			accepted := replacement.single(t, listener, useReusable)
			a.NotEqual(reg.ref, accepted.ref)
			r.remove(held)
			a.Equal(accepted.ref, r.waiting[listener.rid].serial.ref)
			dial.create, dial.operation = 2, 2
			second := d.submit(t, dial)
			a.NotEqual(left.match, second.sender.result.body.match)
			a.Len(r.matches, 2)
			a.Equal(3, r.entries.Len())
			now.move(matchWait)
			a.NoError(r.sweep())
			a.Zero(r.entries.Len())
			a.Empty(r.matches)
			a.Empty(r.refs)
		})
	}
}
