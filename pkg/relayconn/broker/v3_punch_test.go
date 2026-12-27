package broker

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

// Only this test driver supplies local registration snapshots. The real
// owner must first validate a channel, operation and address policy.
type punchSnapshotV3 struct {
	ref             v3Ref
	match           v3Match
	role            byte
	pin, generation [32]byte
}

func (m punchSnapshotV3) BrokerSnapshot() (punchSnapshotV3, bool) {
	return m, m.role == v3Listen && m.ref != (v3Ref{}) && m.match != (v3Match{})
}

func punchFixtureV3(n byte) punchSnapshotV3 {
	return punchSnapshotV3{
		ref: v3Ref{value: [16]byte{n, 1}}, match: v3Match{value: [16]byte{n, 2}},
		role: v3Listen, pin: [32]byte{n, 3}, generation: [32]byte{n, 4},
	}
}

// One channel per endpoint. Share the listener channel across
// registrations and give each dial a fresh socket and channel.
type punchChannelV3 struct {
	e               *v3Endpoint
	n               *udptest.Net
	client, service v3Records
	policy          v3AddressPolicy
}

func punchChannelForV3(t testing.TB, n *udptest.Net, e *v3Endpoint) punchChannelV3 {
	t.Helper()
	c, s := mappedRecordsV3(t, e.route, e.route.local)
	return punchChannelV3{e, n, c, s, addrPolicyV3(t, true, "192.0.2.1/25")}
}

// Feed authenticated Matched records through the actual endpoint. A
// rejected destination produces no result for either path consumer.
func (ch punchChannelV3) checked(t testing.TB, role, id byte, peer netip.AddrPort) v3Operation {
	t.Helper()
	a := require.New(t)
	route := ch.e.route
	owner, op := matchStateV3(ch.client, ch.policy, route.local, peer, role)
	op.match = punchFixtureV3(id).match
	if role == v3Listen {
		op.ref = punchFixtureV3(id).ref
		op.create, op.operation = uint64(id), uint64(id)
		owner.register.v3Tuple = op.v3Tuple
		owner.current = owner.register
	}
	deliver := func(m v3Operation) (v3Operation, error) {
		t.Helper()
		ch.n.Inject(route.remote, route.local, matchRecordV3(t, ch.service, m))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		d, err := ch.e.readBroker(ctx)
		a.NoError(err)
		a.Equal(route.remote, d.from)
		return ch.client.openReply(route, d.data, &owner)
	}
	for _, dest := range []string{"192.0.2.127:2000", "100.64.0.2:2000", "127.0.0.1:2000"} {
		bad := op
		bad.peer = netip.MustParseAddrPort(dest)
		got, err := deliver(bad)
		a.ErrorIs(err, errV3Destination)
		a.Zero(got)
	}
	got, err := deliver(op)
	a.NoError(err)
	a.Equal(op, got)
	return got
}

func (ch punchChannelV3) admit(t testing.TB, server *udppath.BrokerListener[punchSnapshotV3], id byte, peer netip.AddrPort) v3Match {
	t.Helper()
	a := require.New(t)
	listen := ch.checked(t, v3Listen, id, peer)
	start := time.Now()
	slot := server.Route().Begin()
	snapshot := punchFixtureV3(id)
	snapshot.ref, snapshot.match, snapshot.role = listen.ref, listen.match, listen.role
	a.NoError(server.Install(slot, listen.peer, start, start.Add(10*time.Second), snapshot))
	pc := ch.e.PacketConn()
	a.NoError(pc.SetWriteDeadline(start.Add(time.Second)))
	dst, ok := slot.TakeKick()
	a.True(ok)
	_, err := pc.WriteTo([]byte{0}, net.UDPAddrFromAddrPort(dst))
	a.NoError(err)
	a.NoError(pc.SetWriteDeadline(time.Time{}))
	return listen.match
}

func TestV3EndpointPunch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		c := memoryEndpointV3(t, n, clientAddrV3)
		defer c.Close()
		s := memoryEndpointV3(t, n, otherAddrV3)
		defer s.Close()
		server, err := udppath.NewBrokerListener[punchSnapshotV3](s.PacketConn(), udppath.Config{})
		a.NoError(err)
		defer server.Close()
		listener := punchChannelForV3(t, n, s)
		match := listener.admit(t, server, 1, clientAddrV3)
		dial := punchChannelForV3(t, n, c).checked(t, v3Dial, 1, otherAddrV3)
		a.Equal(match, dial.match)
		start := time.Now()
		_, _, h, _, _ := wireV3(t)
		n.Inject(serverAddrV3, clientAddrV3, h.b[:])
		ctx, cancel := context.WithCancel(t.Context())
		p, err := udppath.DialBroker(ctx, c.PacketConn(), dial.peer, start, time.Time{})
		cancel()
		a.NoError(err)
		defer p.Close()
		p.Start()
		d, err := c.readBroker(t.Context())
		a.NoError(err)
		a.Equal(h.b[:], d.data)
		_, err = p.WriteTo([]byte{1, 2}, nil)
		a.NoError(err)
		peer, got, err := server.Accept()
		a.NoError(err)
		a.Equal(punchFixtureV3(1), got)
		defer peer.Close()
		peer.Start()
		receivedV3(t, peer, clientAddrV3, []byte{1, 2})

		// A second client behind the same IP keeps its own snapshot.
		secondAddr := netip.MustParseAddrPort("192.0.2.1:2003")
		other := memoryEndpointV3(t, n, secondAddr)
		defer other.Close()
		match = listener.admit(t, server, 2, secondAddr)
		second := punchChannelForV3(t, n, other).checked(t, v3Dial, 2, otherAddrV3)
		a.Equal(match, second.match)
		p2, err := udppath.DialBroker(t.Context(), other.PacketConn(), second.peer, time.Now(), time.Time{})
		a.NoError(err)
		defer p2.Close()
		_, err = p2.WriteTo([]byte{7}, nil)
		a.NoError(err)
		peer2, got, err := server.Accept()
		a.NoError(err)
		defer peer2.Close()
		a.Equal(punchFixtureV3(2), got)
		peer2.Start()
		receivedV3(t, peer2, secondAddr, []byte{7})
		a.NoError(server.Close())
		a.NoError(peer2.Close())
		a.NoError(p2.Close())
		<-other.done
		time.Sleep(11 * time.Second)
		n.Inject(serverAddrV3, otherAddrV3, h.b[:])
		_, err = peer.WriteTo([]byte{3, 4}, nil)
		a.NoError(err)
		receivedV3(t, p, otherAddrV3, []byte{3, 4})
		d, err = s.readBroker(t.Context())
		a.NoError(err)
		a.Equal(h.b[:], d.data)
		a.NoError(peer.Close())
		<-s.done
		a.NoError(p.Close())
		<-c.done
	})
}

func TestV3EndpointPunchContendedWrite(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := require.New(t)
			e, socket, probe := writerV3(t)
			defer e.Close()
			broker := brokerWriteV3(t.Context(), e, probe)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			start := time.Now()
			go func() {
				_, err := udppath.DialBroker(ctx, e.PacketConn(), otherAddrV3, start, start.Add(50*time.Millisecond))
				result <- err
			}()
			synctest.Wait()
			if cancelled {
				cancel()
				a.ErrorIs(<-result, context.Canceled)
			} else {
				a.ErrorIs(<-result, context.DeadlineExceeded)
				a.Equal(50*time.Millisecond, time.Since(start))
			}
			synctest.Wait()
			a.Equal(1, socket.calls)
			a.Equal(start.Add(time.Second), socket.deadline)
			a.True(e.writeDL.IsZero() && e.readDL.IsZero())
			socket.allow <- struct{}{}
			a.NoError(<-broker)
		})
	}
}

func TestV3EndpointLivePunch(t *testing.T) {
	a := require.New(t)
	broker := loopbackV3(t)
	c, err := newEndpointV3(loopbackV3(t), addressOfV3(t, broker))
	a.NoError(err)
	defer c.Close()
	s, err := newEndpointV3(loopbackV3(t), addressOfV3(t, broker))
	a.NoError(err)
	defer s.Close()
	client, service := loopbackExchangeV3(t, broker, c)
	server, err := udppath.NewBrokerListener[punchSnapshotV3](s.PacketConn(), udppath.Config{})
	a.NoError(err)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	end, _ := ctx.Deadline()
	a.NoError(server.Install(server.Route().Begin(), c.route.local, start, end, punchFixtureV3(3)))
	p, err := udppath.DialBroker(ctx, c.PacketConn(), s.route.local, start, time.Time{})
	a.NoError(err)
	defer p.Close()
	_, err = p.WriteTo([]byte{1}, nil)
	a.NoError(err)
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	peer, got, err := server.Accept()
	a.NoError(err)
	a.Equal(punchFixtureV3(3), got)
	defer peer.Close()
	body := []byte{5, 1, 2, 3}
	_, err = broker.WriteTo(sealV3(t, service, body), net.UDPAddrFromAddrPort(c.route.local))
	a.NoError(err)
	d, err := c.readBroker(ctx)
	a.NoError(err)
	openedV3(t, client, d.data, body)
	client.close()
	service.close()
	a.NoError(server.Close())
	p.Start()
	_, err = peer.WriteTo([]byte{2}, nil)
	a.NoError(err)
	read := make(chan error, 1)
	go func() {
		var b [1]byte
		n, _, err := p.ReadFrom(b[:])
		if err == nil && (n != 1 || b[0] != 2) {
			err = errV3Wire
		}
		read <- err
	}()
	select {
	case err := <-read:
		a.NoError(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
