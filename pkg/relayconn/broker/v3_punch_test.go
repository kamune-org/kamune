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
		start := time.Now()
		a.NoError(server.Install(server.Route().Begin(), clientAddrV3, start, start.Add(10*time.Second), punchFixtureV3(1)))
		_, _, h, _, _ := wireV3(t)
		n.Inject(serverAddrV3, clientAddrV3, h.b[:])
		ctx, cancel := context.WithCancel(t.Context())
		p, err := udppath.DialBroker(ctx, c.PacketConn(), otherAddrV3, start, time.Time{})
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
		a.NoError(server.Install(server.Route().Begin(), secondAddr, start, start.Add(10*time.Second), punchFixtureV3(2)))
		p2, err := udppath.DialBroker(t.Context(), other.PacketConn(), otherAddrV3, start, time.Time{})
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
