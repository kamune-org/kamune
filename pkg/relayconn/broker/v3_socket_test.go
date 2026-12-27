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

func loopbackV3(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.New(t).NoError(err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func addressOfV3(t testing.TB, c net.PacketConn) netip.AddrPort {
	t.Helper()
	ap, ok := udpAddressV3(c.LocalAddr())
	require.New(t).True(ok)
	return ap
}

func TestV3EndpointSocketOwnership(t *testing.T) {
	a := require.New(t)
	broker, local := loopbackV3(t), loopbackV3(t)
	server := addressOfV3(t, broker)
	for _, bad := range []netip.AddrPort{
		{}, addressOfV3(t, local), netip.MustParseAddrPort("0.0.0.0:1"),
		netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("[::1]:123"),
		netip.MustParseAddrPort("224.0.0.1:123"),
	} {
		e, err := newEndpointV3(local, bad)
		a.ErrorIs(err, errV3Source)
		a.Nil(e)
	}
	conn, err := net.DialUDP("udp4", nil, broker.LocalAddr().(*net.UDPAddr))
	a.NoError(err)
	defer conn.Close()
	_, err = newEndpointV3(conn, server)
	a.ErrorIs(err, errV3Source)
	a.NoError(conn.SetDeadline(time.Time{}))
	a.NoError(local.SetDeadline(time.Now().Add(-time.Hour)))
	mapped := netip.AddrPortFrom(netip.AddrFrom16(server.Addr().As16()), server.Port())
	e, err := newEndpointV3(local, mapped)
	a.NoError(err)
	defer e.Close()
	a.Equal(server, e.route.remote)
	a.Equal(addressOfV3(t, local), e.route.local)
	a.NotZero(e.route.socket)
	a.NoError(broker.SetDeadline(time.Now().Add(5 * time.Second)))
	_, err = e.PacketConn().WriteTo([]byte{0}, broker.LocalAddr())
	a.NoError(err)
	receivedV3(t, broker, e.route.local, []byte{0})
	_, err = broker.WriteTo([]byte{1}, local.LocalAddr())
	a.NoError(err)
	a.NoError(e.PacketConn().SetReadDeadline(time.Now().Add(5 * time.Second)))
	receivedV3(t, e.PacketConn(), server, []byte{1})
	a.NoError(e.PacketConn().Close())
	a.ErrorIs(local.SetDeadline(time.Time{}), net.ErrClosed)
}

// Test-only broker driver with one reservation. Run the actual six
// flights over the endpoint, interleaving non-broker packets. No live
// enrollment, dispatch or registration effects are authorized.
func loopbackExchangeV3(t *testing.T, broker *net.UDPConn, e *v3Endpoint) (v3Records, v3Records) {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dl, _ := ctx.Deadline()
	a.NoError(broker.SetDeadline(dl))
	d := deploymentV3(t)
	cr := v3Reservation{route: e.route, limits: capsV3(), budget: v3SetupBudget, clock: clock.Real()}
	sr := cr
	sr.route = v3Route{local: e.route.remote, remote: e.route.local, socket: 42}
	c, probe, err := beginV3(cr, v3Approval{route: cr.route, pin: d.Identity()})
	a.NoError(err)
	defer c.close()
	cookies := &v3Cookies{clock: clock.Real()}
	defer cookies.close()
	toBroker := func(raw []byte) []byte {
		t.Helper()
		a.NoError(e.writeBroker(ctx, dl, raw))
		var buf [65536]byte
		n, addr, err := broker.ReadFrom(buf[:])
		a.NoError(err)
		from, ok := udpAddressV3(addr)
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
	channel, err := randomIDV3()
	a.NoError(err)
	s, err := awaitV3(sr, packetV3(t, p).id, channel, cookies, d.Broker())
	a.NoError(err)
	defer s.close()
	var server, f v3Result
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
	cc, err := takeRecordsV3(c)
	a.NoError(err)
	ss, err := takeRecordsV3(s)
	a.NoError(err)
	t.Cleanup(cc.close)
	t.Cleanup(ss.close)
	body, err := examplesV3()[0].op.encode(v3C2S, v3Once)
	a.NoError(err)
	openedV3(t, ss, toBroker(sealV3(t, cc, body)), body)
	reply, err := examplesV3()[10].op.encode(v3S2C, v3Once)
	a.NoError(err)
	openedV3(t, cc, toClient(sealV3(t, ss, reply)), reply)
	a.NoError(e.PacketConn().SetReadDeadline(dl))
	for i := range server.wire {
		receivedV3(t, e.PacketConn(), sr.route.local, []byte{1, byte(i)})
	}
	a.NoError(e.PacketConn().SetReadDeadline(time.Time{}))
	return cc, ss
}

func TestV3EndpointLoopback(t *testing.T) {
	a := require.New(t)
	broker := loopbackV3(t)
	var endpoints [3]*v3Endpoint
	var clients, servers [3]v3Records
	for i := range endpoints {
		e, err := newEndpointV3(loopbackV3(t), addressOfV3(t, broker))
		a.NoError(err)
		defer e.Close()
		endpoints[i] = e
		clients[i], servers[i] = loopbackExchangeV3(t, broker, e)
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
		_, err := broker.WriteTo(sealV3(t, servers[i], body), e.PacketConn().LocalAddr())
		a.NoError(err)
		d, err := e.readBroker(ctx)
		a.NoError(err)
		openedV3(t, clients[i], d.data, body)
		clients[i].close()
		servers[i].close()
	}
	left, right := endpoints[0].PacketConn(), endpoints[2].PacketConn()
	a.NoError(right.SetReadDeadline(time.Now().Add(5 * time.Second)))
	_, err := left.WriteTo([]byte{0}, right.LocalAddr())
	a.NoError(err)
	receivedV3(t, right, endpoints[0].route.local, []byte{0})
}
