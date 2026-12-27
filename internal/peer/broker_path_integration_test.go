//go:build kamune_v3_integration

package peer

import (
	"encoding/binary"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtaci/kcp-go/v5"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func confirmedBrokerEndpoints(t *testing.T) (brokerPeerFixture, brokerPeerFixture) {
	t.Helper()
	a := require.New(t)
	x, left, right := brokerPairPipe(t, "pair")
	local, remote := mutualBrokerPair(t, left, right)
	a.NoError(left.CommitPair(local))
	a.NoError(right.CommitPair(remote))
	left.Interrupt()
	right.Interrupt()
	return x.left, x.right
}

func (b routeBinding) pathFor(t testing.TB, r V3TestBrokerRoute) V3TestBrokerPathOrder {
	t.Helper()
	u := b.use(t, r)
	clear(u.RID[:])
	return u.Path
}

func (b routeBinding) reusable(side V3TestBrokerRole) V3TestBrokerMatch {
	return V3TestBrokerMatch{
		Role: side, Channel: b.ch.Channel, Create: 7, Reference: [16]byte{9, byte(side)}, Match: [16]byte{10},
	}
}

func (b routeBinding) at() udppath.BrokerDecision {
	now := time.Now()
	return udppath.BrokerDecision{
		Checked: now, Cutoff: now.Add(time.Second),
		Lifetime: udppath.BrokerLifetime{
			Channel: make(chan struct{}), Grant: b.grant.Done(), Endpoint: make(chan struct{}),
		},
	}
}

func (b routeBinding) reserve(t testing.TB, r V3TestBrokerRoute, l V3TestBrokerListener, m V3TestBrokerMatch) V3TestBrokerPairSlot {
	t.Helper()
	a := require.New(t)
	path := b.pathFor(t, r)
	slot, err := path.Reserve(l, m.Role, b.id, m.Channel, m.Create, b.at())
	a.NoError(err)
	t.Cleanup(slot.Retire)
	_, err = path.Reserve(l, m.Role, b.id, m.Channel, m.Create, b.at())
	a.ErrorIs(err, ErrAssociation)
	return slot
}

func (b routeBinding) deliver(t testing.TB, slot V3TestBrokerPairSlot, m V3TestBrokerMatch, addr netip.AddrPort) V3TestBrokerPairPath {
	t.Helper()
	a := require.New(t)
	now := time.Now()
	v, err := slot.Match(m, addr, now, now.Add(time.Minute))
	a.NoError(err)
	a.False(v.Accepted().Before(now))
	a.True(v.Matches(slot, m, addr))
	_, err = slot.Match(m, addr, now, now.Add(time.Minute))
	a.ErrorIs(err, ErrAssociation)
	return v
}

func TestBrokerPairedAssociation(t *testing.T) {
	a := require.New(t)
	l := testBrokerDispatch(t)
	self, other := confirmedBrokerEndpoints(t)
	b := routeGrant(t, self, engine.V3TestListen, 1)
	r := b.selectFor(t, self, other.id)
	m := b.reusable(V3TestBrokerListen)
	peer := netip.MustParseAddrPort("192.0.2.11:9200")
	slot := b.reserve(t, r, l, m)
	_, err := l.Accept()
	a.ErrorIs(err, ErrAssociation)
	_, err = l.prepare(m, peer)
	a.ErrorIs(err, ErrAssociation)
	_, err = m.association(listener)
	a.ErrorIs(err, ErrAssociation)
	_, err = m.Dialer(peer)
	a.ErrorIs(err, ErrAssociation)
	now := time.Now()
	end := now.Add(time.Minute)
	for _, edit := range []func(*V3TestBrokerMatch){
		func(m *V3TestBrokerMatch) { m.owner = new(byte) },
		func(m *V3TestBrokerMatch) { m.Attempt = brokerWitness(t) },
		func(m *V3TestBrokerMatch) { m.Expected = other.id },
		func(m *V3TestBrokerMatch) { m.Role = V3TestBrokerDial },
		func(m *V3TestBrokerMatch) { m.Reference = [16]byte{} },
		func(m *V3TestBrokerMatch) { m.Match = [16]byte{} },
		func(m *V3TestBrokerMatch) { m.Channel[0]++ },
		func(m *V3TestBrokerMatch) { m.Create++ },
		func(m *V3TestBrokerMatch) { m.Instance[0]++ },
		func(m *V3TestBrokerMatch) { m.HasInviter = true },
		func(m *V3TestBrokerMatch) { m.Inviter[0]++ },
	} {
		bad := m
		edit(&bad)
		_, err := slot.Match(bad, peer, now, end)
		a.ErrorIs(err, ErrAssociation)
	}
	v := b.deliver(t, slot, m, peer)
	_, err = v.Dialer()
	a.ErrorIs(err, ErrAssociation)
	a.False(v.Matches(slot, m, netip.AddrPortFrom(peer.Addr(), 9201)))
	want := v.bound.match
	a.True(want.bound(listener))
	a.Equal(self.id, want.origin.pair.before.Local)
	a.Equal(other.id, want.origin.pair.before.Remote)
	a.Equal(want.required, generation(want.origin.pair.before.Generation))
	a.Equal(r.choice.pin.Contact, want.origin.pair.contact)
	a.Equal(r.choice.pin.Number, want.origin.pair.pin)
	a.True(want.origin.owner == r.choice.peers.mark)
	a.Zero(want.origin.instance)
	a.Zero(want.origin.attempt)
	a.ErrorIs(brokerPath(peer, true, want).preflight(listener, other.id), ErrAssociation)
	for _, change := range []func(*association){
		func(a *association) { a.origin.instance[0]++ },
		func(a *association) { a.origin.attempt = brokerWitness(t) },
		func(a *association) { a.origin.owner = nil },
		func(a *association) { a.origin.pair.order = nil },
		func(a *association) { a.origin.pair.before.Local = other.id },
		func(a *association) { a.origin.pair.before.Number = 0 },
		func(a *association) { a.origin.pair.contact = peerpin.Contact{} },
		func(a *association) { a.origin.pair.pin = 0 },
		func(a *association) { a.required = generation{} },
		func(a *association) { a.required[1]++ },
		func(a *association) { a.expected = expectations{} },
		func(a *association) { a.expected = expectations{}.withPeers(other.id, self.id) },
		func(a *association) { a.expected.hasDigest = true },
	} {
		bad := want
		change(&bad)
		_, ok := bad.BrokerSnapshot()
		a.False(ok)
	}
	for _, x := range []any{slot, v, v.bound, want.origin.pair, b.pathFor(t, r)} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", x))
		a.Equal("[redacted]", slog.AnyValue(x).Resolve().String())
		data, err := json.Marshal(x)
		a.NoError(err)
		a.Equal(`"[redacted]"`, string(data))
	}
}

func TestBrokerPairedListenerKey(t *testing.T) {
	a := require.New(t)
	x, y := confirmedBrokerEndpoints(t)
	b := routeGrant(t, x, engine.V3TestListen, 1)
	c := routeGrant(t, x, engine.V3TestListen, 2)
	d := routeGrant(t, y, engine.V3TestDial, 3)
	path := b.pathFor(t, b.selectFor(t, x, y.id))
	key, err := path.ListenerKey()
	a.NoError(err)
	for _, channel := range []routeBinding{b, c} {
		actual, err := channel.pathFor(t, channel.selectFor(t, x, y.id)).ListenerKey()
		a.NoError(err)
		a.True(key == actual)
	}
	a.Equal("[redacted]", fmt.Sprintf("%#v", key))
	a.Equal("[redacted]", slog.AnyValue(key).Resolve().String())
	raw, err := json.Marshal(key)
	a.NoError(err)
	a.Equal(`"[redacted]"`, string(raw))
	l := testBrokerDispatch(t)
	slot, err := path.Reserve(l, V3TestBrokerListen, b.id, b.ch.Channel, 1, b.at())
	a.NoError(err)
	defer slot.Retire()
	a.True(key.brokerRouteKey == slot.ticket.origin.pair.listenerRoute())
	for _, bad := range []V3TestBrokerPathOrder{{}, path, d.pathFor(t, d.selectFor(t, y, x.id))} {
		rejected, err := bad.ListenerKey()
		a.ErrorIs(err, ErrAssociation)
		a.Zero(rejected)
	}
}

func TestBrokerPairedRouteKey(t *testing.T) {
	a := require.New(t)
	l := testBrokerDispatch(t)
	x, y := confirmedBrokerEndpoints(t)
	b := routeGrant(t, x, engine.V3TestListen, 1)
	c := routeGrant(t, x, engine.V3TestListen, 2)
	r, q := b.selectFor(t, x, y.id), c.selectFor(t, x, y.id)
	m, next := b.reusable(V3TestBrokerListen), c.reusable(V3TestBrokerListen)
	addr := netip.MustParseAddrPort("198.51.100.6:7101")
	first := b.reserve(t, r, l, m)
	key := first.ticket.origin.pair.listenerRoute()
	for _, swap := range []func(*brokerRouteKey){
		func(k *brokerRouteKey) { k.pair.Local, k.pair.Remote = k.pair.Remote, k.pair.Local },
		func(k *brokerRouteKey) { k.pair.Local = freshKey(t).Identity() },
		func(k *brokerRouteKey) { k.pair.Remote = freshKey(t).Identity() },
		func(k *brokerRouteKey) { k.generation[0]++ },
		func(k *brokerRouteKey) { k.service[0]++ },
		func(k *brokerRouteKey) { k.side = dialer },
	} {
		bad := key
		swap(&bad)
		a.False(key == bad)
	}
	_, err := c.pathFor(t, q).Reserve(l, next.Role, c.id, next.Channel, next.Create, c.at())
	a.ErrorIs(err, udppath.ErrBrokerMatch)
	v := b.deliver(t, first, m, addr)
	second := c.reserve(t, q, l, next)
	a.False(v.Matches(second, m, addr))
	select {
	case <-first.Superseded():
	default:
		t.Fatal("channel rotation lost the prior route")
	}
	a.True(first.ticket.watch.WaitForDispatch(nil, first.Superseded()))
	v2 := c.deliver(t, second, next, addr)
	a.ErrorIs(v.bound.delivery.Install(time.Now().Add(time.Second), nil), udppath.ErrBrokerMatch)
	first.Retire()
	a.NoError(v2.bound.delivery.Install(time.Now().Add(time.Second), nil))
	changed := second.ticket.origin.pair
	changed.order = new(byte)
	changed.pin++
	changed.before.Number++
	changed.before.Authority++
	a.True(key == changed.listenerRoute())
	_, ok := second.ticket.slot.TakeKick()
	a.True(ok)
}

// A data-free KCP window report moves the RFC008 path out of HALF_OPEN.
// Only this isolated transport fixture supplies it. The live peer driver
// must start directly with the real peer handshake, with no extra marker.
func TestBrokerPairedKCP(t *testing.T) {
	a := require.New(t)
	left, right := confirmedBrokerEndpoints(t)
	n := udptest.New()
	server := netip.MustParseAddrPort("192.0.2.11:9100")
	client := netip.MustParseAddrPort("198.51.100.31:9101")
	reported := netip.AddrPortFrom(client.Addr(), 9202)
	pc, err := n.Listen(server.String())
	a.NoError(err)
	l, err := V3TestListenBroker(pc)
	a.NoError(err)
	defer l.Close()
	dc, err := n.Listen(client.String())
	a.NoError(err)
	defer dc.Close()
	b := routeGrant(t, left, engine.V3TestListen, 1)
	c := routeGrant(t, right, engine.V3TestDial, 2)
	r := b.selectFor(t, left, right.id)
	q := c.selectFor(t, right, left.id)
	m := b.reusable(V3TestBrokerListen)
	d := c.reusable(V3TestBrokerDial)
	first := b.reserve(t, r, l, m)
	second := c.reserve(t, q, V3TestBrokerListener{}, d)
	listen := b.deliver(t, first, m, reported)
	dial := c.deliver(t, second, d, server)
	ctx := brokerPeerCtx(t)
	end, _ := ctx.Deadline()
	dialerPath, err := dial.Dialer()
	a.NoError(err)
	_, err = dial.Dialer()
	a.ErrorIs(err, ErrAssociation)
	var outgoing V3TestBrokerStream
	incoming, err := listen.Accept(ctx, l, end, func(install V3TestBrokerInstall) error {
		slot, err := install(end, ctx.Done())
		if err != nil {
			return err
		}
		dst, ok := slot.TakeKick()
		a.True(ok && dst == reported)
		path, err := udppath.DialBroker(ctx, dc, server, dial.Accepted(), time.Time{})
		if err != nil {
			return err
		}
		outgoing, err = dialerPath.Open(path)
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = outgoing.Close() })
		a.ErrorIs(outgoing.Probe(true, end), ErrAssociation)
		a.True(dial.Captured(outgoing, server))
		slot.Retire()
		b.grant.Close()
		c.grant.Close()
		r.Close()
		q.Close()
		var report [kcp.IKCP_OVERHEAD]byte
		binary.LittleEndian.PutUint32(report[:], path.Conv())
		report[4] = kcp.IKCP_CMD_WINS
		binary.LittleEndian.PutUint16(report[6:], 128)
		_, err = path.WriteTo(report[:], path.RemoteUDPAddr())
		return err
	})
	a.NoError(err)
	defer incoming.Close()
	a.NoError(l.Close())
	a.True(listen.Captured(incoming, client))
	a.False(listen.Captured(incoming, reported))
	a.False(listen.Captured(outgoing, server))
	a.False(incoming.Captured(m, client))
	a.False(dial.Captured(incoming, client))
	a.ErrorIs(incoming.Probe(false, end), ErrAssociation)
	a.NoError(incoming.stream.path.check(listener, left.id, right.id))
	a.NoError(outgoing.stream.path.check(dialer, right.id, left.id))
	a.ErrorIs(incoming.stream.path.check(listener, left.id, freshKey(t).Identity()), ErrPeerKeyMismatch)
	a.Empty(l.dispatch.waiting)
}
