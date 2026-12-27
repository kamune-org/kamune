package broker

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type registryPeerV3 struct {
	r               *v3Registry
	client, service v3Records
}

func registryV3(t testing.TB, limits v3RegistryLimits) (*v3Registry, *clockV3) {
	t.Helper()
	now := timeV3()
	r, err := newRegistryV3(now, limits)
	require.New(t).NoError(err)
	return r, now
}

func joinRegistryV3(t testing.TB, r *v3Registry, now *clockV3, addr netip.AddrPort) registryPeerV3 {
	t.Helper()
	route := v3Route{local: addr, remote: serverAddrV3, socket: uint64(addr.Port())}
	client, service := recordsAtV3(t, route, addr, now)
	require.New(t).NoError(r.attach(service.ch))
	t.Cleanup(func() { r.detach(service.ch) })
	return registryPeerV3{r, client, service}
}

func (p registryPeerV3) request(t testing.TB, op v3Operation) (v3Replies, error) {
	t.Helper()
	raw := requestWireV3(t, p.client, op)
	return p.r.receive(p.service.ch, p.service.ch.route, raw)
}

func (p registryPeerV3) submit(t testing.TB, op v3Operation) v3Replies {
	t.Helper()
	got, err := p.request(t, op)
	require.New(t).NoError(err)
	return got
}

// Each recovery attempt needs a fresh protected record. No registry
// outcome can supply its own channel, route or response decoder.
func (p registryPeerV3) read(t testing.TB, reply v3Reply, use byte) v3Operation {
	t.Helper()
	a := require.New(t)
	a.Same(p.service.ch, reply.channel)
	packet, err := p.r.seal(reply)
	a.NoError(err)
	a.Equal(p.service.ch.route, packet.route)
	body, err := p.client.open(p.client.ch.route, packet.wire)
	a.NoError(err)
	defer clear(body)
	got, err := decodeOperationV3(body, v3S2C, use)
	a.NoError(err)
	a.Equal(reply.result.body, got)
	return got
}

func (p registryPeerV3) single(t testing.TB, op v3Operation, use byte) v3Operation {
	t.Helper()
	replies := p.submit(t, op)
	require.New(t).Zero(replies.waiting)
	return p.read(t, replies.sender, use)
}

func registerV3(id uint64, role, use byte) v3Operation {
	op := examplesV3()[2].op
	if use == v3Once {
		op = examplesV3()[role-1].op
	}
	op.create, op.operation, op.role = id, id, role
	return op
}

func redeemV3(listener, accepted v3Operation, create uint64) v3Operation {
	o := listener
	o.create, o.operation, o.role = create, create, v3Dial
	o.instance, o.expiry = accepted.instance, accepted.expiry
	return o
}

func ackV3(match v3Operation) v3Operation {
	return v3Operation{kind: v3Ack, v3Tuple: match.v3Tuple, ref: match.ref, match: match.match}
}

func mutationV3(kind byte, reg, ack v3Operation, n uint64) v3Operation {
	return v3Operation{kind: kind, v3Tuple: v3Tuple{reg.create, n, n + 1000}, ref: ack.ref}
}

func TestV3RegistryInvitationRecovery(t *testing.T) {
	a := require.New(t)
	limits := registryCapsV3()
	limits.history.results = 1
	limits.lease.invitation = 90 * time.Second
	r, now := registryV3(t, limits)
	l := joinRegistryV3(t, r, now, clientAddrV3)
	d := joinRegistryV3(t, r, now, otherAddrV3)
	start := now.Now()
	reg := registerV3(1, v3Listen, v3Once)
	accepted := l.single(t, reg, v3Once)
	a.EqualValues(v3Registered, accepted.kind)
	a.Equal(reg.v3Tuple, accepted.v3Tuple)
	a.NotZero(accepted.ref)
	a.NotZero(accepted.instance)
	a.Equal(uint64(start.Unix()+90), accepted.expiry)
	a.EqualValues(60, accepted.lease)
	a.Equal(clientAddrV3, accepted.self)

	now.move(30 * time.Second)
	refresh := mutationV3(v3Refresh, reg, accepted, 2)
	renewed := l.single(t, refresh, v3Once)
	a.Equal(refresh.v3Tuple, renewed.v3Tuple)
	a.Equal(accepted.ref, renewed.ref)
	a.Equal(accepted.instance, renewed.instance)
	a.Equal(accepted.expiry, renewed.expiry)
	// Lose the original match on both sides, after the generic cache
	// has already evicted the listener's creation result.
	dial := redeemV3(reg, accepted, 1)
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
	left := l.read(t, l.submit(t, reg).sender, v3Once)
	right := d.read(t, d.submit(t, dial).sender, v3Once)
	a.Equal(lost.waiting.result.body, left)
	a.Equal(lost.sender.result.body, right)
	a.EqualValues(v3Matched, left.kind)
	a.EqualValues(v3Matched, right.kind)
	a.Equal(left.match, right.match)
	a.NotZero(left.match)
	a.Equal(reg.v3Tuple, left.v3Tuple)
	a.Equal(dial.v3Tuple, right.v3Tuple)
	a.Equal(accepted.ref, left.ref)
	a.NotEqual(left.ref, right.ref)
	a.EqualValues(v3Listen, left.role)
	a.EqualValues(v3Dial, right.role)
	a.Equal(clientAddrV3, left.self)
	a.Equal(otherAddrV3, right.self)
	a.Equal(left.peer, right.self)
	a.Equal(right.peer, left.self)
	for _, m := range []v3Operation{left, right} {
		a.Equal(accepted.instance, m.instance)
		a.Equal(accepted.expiry, m.expiry)
	}
	a.EqualValues(v3Unknown, l.single(t, refresh, v3Once).reason)
	a.EqualValues(v3Stale, l.single(t, mutationV3(v3Withdraw, reg, accepted, 3), v3Once).reason)
	changed := dial
	changed.created++
	_, err := d.request(t, changed)
	a.ErrorIs(err, errV3Conflict)
	ls := r.byID[l.service.ch.id].slots[reg.create]
	ds := r.byID[d.service.ch.id].slots[dial.create]
	for _, field := range []string{"ref", "match", "tuple"} {
		bad := ackV3(left)
		switch field {
		case "ref":
			bad.ref = right.ref
		case "match":
			bad.match.value[0] ^= 1
		case "tuple":
			bad.operation++
		}
		_, err := l.request(t, bad)
		a.ErrorIs(err, errV3Association)
	}
	a.False(ls.notice.acked)
	a.Zero(l.submit(t, ackV3(left)))
	a.Zero(l.submit(t, ackV3(left)))
	a.True(ls.notice.acked)
	a.False(ds.notice.acked)
	now.move(v3MatchWait - 1)
	recovered := l.submit(t, reg)
	a.Equal(lost.waiting.result, recovered.sender.result)
	a.Zero(recovered.waiting)
	a.Equal(right, d.single(t, dial, v3Once))
	now.move(1)
	for _, tc := range []struct {
		peer registryPeerV3
		reg  v3Operation
	}{{l, reg}, {d, dial}} {
		a.EqualValues(v3Unknown, tc.peer.single(t, tc.reg, v3Once).reason)
	}
	a.Empty(r.refs)
	a.Empty(r.matches)
	a.Empty(r.instances)
	a.Zero(r.entries.Len())
	a.Equal("[redacted]", fmt.Sprintf("%#v", r))
	a.Equal("[redacted]", fmt.Sprintf("%#v", lost))
}

func TestV3RegistryReusable(t *testing.T) {
	for _, first := range []byte{v3Listen, v3Dial} {
		t.Run(fmt.Sprint(first), func(t *testing.T) {
			a := require.New(t)
			r, now := registryV3(t, registryCapsV3())
			l := joinRegistryV3(t, r, now, clientAddrV3)
			d := joinRegistryV3(t, r, now, otherAddrV3)
			listener, dial := registerV3(1, v3Listen, v3Reuse), registerV3(1, v3Dial, v3Reuse)
			if first == v3Dial {
				l, d = d, l
				listener, dial = dial, listener
			}
			reg := l.single(t, listener, v3Reuse)
			a.EqualValues(v3Registered, reg.kind)
			a.Zero(reg.instance)
			a.Zero(reg.expiry)
			held := r.waiting[listener.rid]
			out := d.submit(t, dial)
			left := l.read(t, out.waiting, v3Reuse)
			right := d.read(t, out.sender, v3Reuse)
			a.Equal(reg.ref, left.ref)
			a.Equal(left.match, right.match)
			a.Equal(listener.role, left.role)
			a.Equal(dial.role, right.role)
			a.Empty(r.waiting)
			// One channel retires. Only its own delivery is lost.
			r.detach(l.service.ch)
			r.detach(l.service.ch)
			a.Equal(1, r.matches[left.match])
			a.Equal(right, d.single(t, dial, v3Reuse))
			a.Nil(l.service.ch.keys)
			replacement := joinRegistryV3(t, r, now, l.client.ch.route.local)
			accepted := replacement.single(t, listener, v3Reuse)
			a.NotEqual(reg.ref, accepted.ref)
			r.remove(held)
			a.Equal(accepted.ref, r.waiting[listener.rid].serial.ref)
			dial.create, dial.operation = 2, 2
			second := d.submit(t, dial)
			a.NotEqual(left.match, second.sender.result.body.match)
			a.Len(r.matches, 2)
			a.Equal(3, r.entries.Len())
			now.move(v3MatchWait)
			a.NoError(r.sweep())
			a.Zero(r.entries.Len())
			a.Empty(r.matches)
			a.Empty(r.refs)
		})
	}
}
