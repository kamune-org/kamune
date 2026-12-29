package broker

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clock"
)

func loopback(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.New(t).NoError(err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func addressOf(t testing.TB, c net.PacketConn) netip.AddrPort {
	t.Helper()
	ap, ok := udpAddress(c.LocalAddr())
	require.New(t).True(ok)
	return ap
}

func TestEndpointSocketOwnership(t *testing.T) {
	a := require.New(t)
	broker, local := loopback(t), loopback(t)
	server := addressOf(t, broker)
	for _, bad := range []netip.AddrPort{
		{}, addressOf(t, local), netip.MustParseAddrPort("0.0.0.0:1"),
		netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("[::1]:123"),
		netip.MustParseAddrPort("224.0.0.1:123"),
	} {
		e, err := newEndpoint(local, bad)
		a.ErrorIs(err, errSource)
		a.Nil(e)
	}
	conn, err := net.DialUDP("udp4", nil, broker.LocalAddr().(*net.UDPAddr))
	a.NoError(err)
	defer conn.Close()
	_, err = newEndpoint(conn, server)
	a.ErrorIs(err, errSource)
	a.NoError(conn.SetDeadline(time.Time{}))
	a.NoError(local.SetDeadline(time.Now().Add(-time.Hour)))
	mapped := netip.AddrPortFrom(netip.AddrFrom16(server.Addr().As16()), server.Port())
	e, err := newEndpoint(local, mapped)
	a.NoError(err)
	defer e.Close()
	a.Equal(server, e.route.remote)
	a.Equal(addressOf(t, local), e.route.local)
	a.NotZero(e.route.socket)
	a.NoError(broker.SetDeadline(time.Now().Add(5 * time.Second)))
	_, err = e.PacketConn().WriteTo([]byte{0}, broker.LocalAddr())
	a.NoError(err)
	received(t, broker, e.route.local, []byte{0})
	_, err = broker.WriteTo([]byte{1}, local.LocalAddr())
	a.NoError(err)
	a.NoError(e.PacketConn().SetReadDeadline(time.Now().Add(5 * time.Second)))
	received(t, e.PacketConn(), server, []byte{1})
	a.NoError(e.PacketConn().Close())
	a.ErrorIs(local.SetDeadline(time.Time{}), net.ErrClosed)
}

// Test-only broker driver with one reservation. Run the actual six
// flights over the endpoint, interleaving non-broker packets. No live
// enrollment, dispatch or registration effects are authorized.
func loopbackExchange(t *testing.T, broker *net.UDPConn, e *socketEndpoint) (recordState, recordState) {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dl, _ := ctx.Deadline()
	a.NoError(broker.SetDeadline(dl))
	d := testDeployment(t)
	cr := setupReservation{route: e.route, limits: testLimits(), budget: setupBudget, clock: clock.Real()}
	sr := cr
	sr.route = wireRoute{local: e.route.remote, remote: e.route.local, socket: 42}
	c, probe, err := begin(cr, setupApproval{route: cr.route, pin: d.Identity()})
	a.NoError(err)
	defer c.close()
	cookies := &cookieKeys{clock: clock.Real()}
	defer cookies.close()
	toBroker := func(raw []byte) []byte {
		t.Helper()
		a.NoError(e.writeBroker(ctx, dl, raw))
		var buf [65536]byte
		n, addr, err := broker.ReadFrom(buf[:])
		a.NoError(err)
		from, ok := udpAddress(addr)
		a.True(ok)
		a.Equal(sr.route.remote, from)
		a.Equal(raw, buf[:n])
		return buf[:n]
	}
	toClient := func(raw []byte) []byte {
		t.Helper()
		n, err := broker.WriteTo(raw, e.PacketConn().LocalAddr())
		a.NoError(err)
		a.Equal(len(raw), n)
		d, err := e.readBroker(ctx)
		a.NoError(err)
		a.Equal(sr.route.local, d.from)
		a.Equal(raw, d.data)
		return d.data
	}
	p := toBroker(probe[0])
	b, err := cookies.issue(sr.route.remote, p)
	a.NoError(err)
	client, err := c.feed(cr.route, toClient(b))
	a.NoError(err)
	channel, err := randomID()
	a.NoError(err)
	s, err := await(sr, testPacket(t, p).id, channel, cookies, d.Broker())
	a.NoError(err)
	defer s.close()
	var server, f setupResult
	for _, piece := range client.wire {
		server, err = s.feed(sr.route, toBroker(piece))
		a.NoError(err)
	}
	a.Len(server.wire, 7)
	for i, piece := range server.wire {
		_, err = broker.WriteTo([]byte{1, byte(i)}, e.PacketConn().LocalAddr())
		a.NoError(err)
		f, err = c.feed(cr.route, toClient(piece))
		a.NoError(err)
	}
	a.Len(f.wire, 1)
	r, err := s.feed(sr.route, toBroker(f.wire[0]))
	a.NoError(err)
	a.Len(r.wire, 1)
	_, err = c.feed(cr.route, toClient(r.wire[0]))
	a.NoError(err)
	cc, err := takeRecords(c)
	a.NoError(err)
	ss, err := takeRecords(s)
	a.NoError(err)
	t.Cleanup(cc.close)
	t.Cleanup(ss.close)
	body, err := examples()[0].op.encode(c2S, useOnce)
	a.NoError(err)
	opened(t, ss, toBroker(seal(t, cc, body)), body)
	reply, err := examples()[10].op.encode(s2C, useOnce)
	a.NoError(err)
	opened(t, cc, toClient(seal(t, ss, reply)), reply)
	a.NoError(e.PacketConn().SetReadDeadline(dl))
	for i := range server.wire {
		received(t, e.PacketConn(), sr.route.local, []byte{1, byte(i)})
	}
	a.NoError(e.PacketConn().SetReadDeadline(time.Time{}))
	return cc, ss
}

func TestEndpointLoopback(t *testing.T) {
	a := require.New(t)
	broker := loopback(t)
	var endpoints [3]*socketEndpoint
	var clients, servers [3]recordState
	for i := range endpoints {
		e, err := newEndpoint(loopback(t), addressOf(t, broker))
		a.NoError(err)
		defer e.Close()
		endpoints[i] = e
		clients[i], servers[i] = loopbackExchange(t, broker, e)
		for j := range i {
			a.NotEqual(e.route.socket, endpoints[j].route.socket)
			a.NotEqual(e.route.local, endpoints[j].route.local)
			a.NotEqual(clients[i].ch.id, clients[j].ch.id)
		}
	}
	a.NoError(endpoints[1].PacketConn().Close())
	for _, i := range []int{0, 2} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		e := endpoints[i]
		body := []byte{byte(i + 1)}
		_, err := broker.WriteTo(seal(t, servers[i], body), e.PacketConn().LocalAddr())
		a.NoError(err)
		d, err := e.readBroker(ctx)
		a.NoError(err)
		opened(t, clients[i], d.data, body)
		clients[i].close()
		servers[i].close()
	}
	left, right := endpoints[0].PacketConn(), endpoints[2].PacketConn()
	// Check the native UDP reader before delivering the next path
	// datagram. A truncated packet must not reach either queue.
	other := loopback(t)
	before := endpoints[2].stats()
	for _, size := range []int{1501, 8192} {
		n, err := other.WriteTo(make([]byte, size), right.LocalAddr())
		a.NoError(err)
		a.Equal(size, n)
	}
	a.Eventually(func() bool {
		return endpoints[2].stats().oversize == before.oversize+2
	}, 3*time.Second, time.Millisecond)
	a.Equal(before.readErrors, endpoints[2].stats().readErrors)
	a.NoError(right.SetReadDeadline(time.Now().Add(5 * time.Second)))
	_, err := left.WriteTo([]byte{0}, right.LocalAddr())
	a.NoError(err)
	received(t, right, endpoints[0].route.local, []byte{0})
}
