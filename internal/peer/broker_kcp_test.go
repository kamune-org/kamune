package peer

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtaci/kcp-go/v5"

	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/pkg/attest"
)

func listenerMatch(e expectations) association {
	return association{
		origin:       brokerOrigin{create: 1, channel: [16]byte{3}, instance: [16]byte{4}},
		registration: [16]byte{1}, match: [16]byte{2}, side: listener, expected: e,
	}
}

func TestBrokerSnapshot(t *testing.T) {
	a := require.New(t)
	for _, bad := range []association{
		{side: dialer, registration: [16]byte{1}, match: [16]byte{2}},
		{side: listener, match: [16]byte{1}},
		{side: listener, registration: [16]byte{2}},
	} {
		got, ok := bad.BrokerSnapshot()
		a.False(ok)
		a.Zero(got)
	}
	for _, change := range []func(*association){
		func(a *association) { a.origin.create = 0 },
		func(a *association) { a.origin.channel = [16]byte{} },
		func(a *association) { a.origin.instance = [16]byte{} },
		func(a *association) { a.registration = [16]byte{} },
		func(a *association) { a.match = [16]byte{} },
		func(a *association) { a.side = dialer },
	} {
		bad := listenerMatch(expectations{})
		change(&bad)
		_, ok := bad.BrokerSnapshot()
		a.False(ok)
		p := brokerPath(netip.MustParseAddrPort("192.0.2.1:9200"), true, bad)
		a.ErrorIs(p.preflight(listener, freshKey(t).Identity()), ErrAssociation)
	}
	local, x, y := freshKey(t).Identity(), freshKey(t).Identity(), freshKey(t).Identity()
	makePath := func(e expectations) path {
		got, ok := listenerMatch(e).BrokerSnapshot()
		a.True(ok)
		a.Zero(got.required)
		return brokerPath(netip.MustParseAddrPort("127.0.0.1:9001"), true, got)
	}
	var e expectations
	a.NoError(makePath(e).check(listener, local, x))
	a.ErrorIs(makePath(e).check(listener, local, local), ErrSelfConnection)
	a.ErrorIs(makePath(e.withPeers()).preflight(listener, local), ErrPeerKeyMismatch)
	a.ErrorIs(makePath(e.withDigest([32]byte{})).check(listener, local, x), ErrPeerKeyMismatch)
	original := e.withPeers(x)
	p := makePath(original)
	clear(original.allowed)
	a.NoError(p.check(listener, local, x))
	a.ErrorIs(p.withPeers(y).preflight(listener, local), ErrPeerKeyMismatch)
	a.ErrorIs(p.check(listener, local, y), ErrPeerKeyMismatch)
}

// There is one reader. Its next ReadFrom starts only after it finished
// routing the previous DATA and queued the path.
type brokerTestSocket struct {
	*net.UDPConn
	queued   chan struct{}
	data     bool
	oversize atomic.Bool
}

func (c *brokerTestSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.data {
		close(c.queued)
		c.data = false
	}
	n, addr, err := c.UDPConn.ReadFrom(p)
	if n > 0 && p[0] == 0x05 {
		select {
		case <-c.queued:
		default:
			c.data = true
		}
	}
	return n, addr, err
}

func (c *brokerTestSocket) WriteTo(p []byte, to net.Addr) (int, error) {
	if len(p) > udppath.MaxDatagram {
		c.oversize.Store(true)
	}
	return c.UDPConn.WriteTo(p, to)
}

func brokerSocket(t testing.TB) *brokerTestSocket {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.New(t).NoError(err)
	c := &brokerTestSocket{UDPConn: pc, queued: make(chan struct{})}
	t.Cleanup(func() {
		_ = c.Close()
		require.New(t).False(c.oversize.Load())
	})
	return c
}

// Only the test driver supplies match timing, registration ownership
// and addresses. Replace the route after DATA and before accepting it.
func brokerKCPPair(t testing.TB, original association) (stream, func() brokerStream) {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	dl, _ := ctx.Deadline()
	left, right := brokerSocket(t), brokerSocket(t)
	l, err := udppath.NewBrokerListener[association](right, udppath.Config{})
	a.NoError(err)
	t.Cleanup(func() { _ = l.Close() })
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	t.Cleanup(func() { stop() })
	actual := left.LocalAddr().(*net.UDPAddr).AddrPort()
	advertised := netip.AddrPortFrom(actual.Addr(), actual.Port()%65535+1)
	route := l.Route()
	start := time.Now()
	a.NoError(l.Install(route.Begin(), advertised, start, dl, original))
	p, err := udppath.DialBroker(ctx, left, right.LocalAddr().(*net.UDPAddr).AddrPort(), start, dl)
	a.NoError(err)
	t.Cleanup(func() { _ = p.Close() })
	client, err := kcp.NewConn4(p.Conv(), p.RemoteUDPAddr(), nil, 0, 0, true, p)
	a.NoError(err)
	t.Cleanup(func() { _ = client.Close() })
	a.True(client.SetMtu(udppath.KCPMTU))
	client.SetACKNoDelay(true)
	a.NoError(client.SetDeadline(dl))
	p.Start()

	return stream{client}, func() brokerStream {
		select {
		case <-right.queued:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		next := listenerMatch(expectations{})
		next.registration[0], next.match[0] = 3, 4
		a.NoError(l.Install(route.Begin(), actual, time.Now(), dl, next))
		begin := time.Now()
		got, err := acceptBrokerKCP(l)
		a.NoError(err)
		t.Cleanup(func() {
			_ = got.wire.Close()
			require.New(t).ErrorIs(right.SetDeadline(time.Time{}), net.ErrClosed)
		})
		a.False(got.start.Before(begin))
		a.True(got.path.returnRoutable && got.path.broker)
		a.Equal(actual, got.path.remote)
		a.Equal(actual, got.wire.RemoteAddr().(*net.UDPAddr).AddrPort())
		a.Equal(original, *got.path.match)
		a.Equal(original.expected, got.path.expected)
		a.NoError(got.wire.SetDeadline(dl))
		a.NoError(l.Close())
		a.NoError(right.SetReadDeadline(time.Time{}))
		return got
	}
}

func brokerRecordedStreams(t testing.TB) (carrier, func() carrier) {
	v := recorded(t)
	id := v.key(t, "initiator").Identity()
	original := listenerMatch(expectations{}.withPeers(id))
	original.required = generation{3}
	c, accept := brokerKCPPair(t, original)
	return c, func() carrier {
		got := accept()
		require.New(t).NoError(got.path.check(listener, v.key(t, "responder").Identity(), id))
		return got.wire
	}
}

func TestBrokerKCPInterruption(t *testing.T) {
	a := require.New(t)
	c, accept := brokerKCPPair(t, listenerMatch(expectations{}))
	a.NoError(writeFrame(c, []byte{1}))
	got := accept()
	_, err := got.wire.readFrame(exactFrame(1))
	a.NoError(err)
	read := make(chan error, 1)
	go func() {
		_, err := got.wire.readFrame(exactFrame(1))
		read <- err
	}()
	a.NoError(got.wire.Close())
	select {
	case err := <-read:
		a.Error(err)
		a.NotErrorIs(err, ErrPeerClose)
	case <-time.After(3 * time.Second):
		t.Fatal("KCP read survived local close")
	}
	_, err = c.readFrame(exactFrame(1))
	a.Error(err)
	a.NotErrorIs(err, ErrPeerClose)
	a.NotErrorIs(err, ErrIdle)
}

func TestBrokerKCPListenerClose(t *testing.T) {
	a := require.New(t)
	pc := brokerSocket(t)
	l, err := udppath.NewBrokerListener[association](pc, udppath.Config{})
	a.NoError(err)
	done := make(chan error, 1)
	go func() {
		_, err := acceptBrokerKCP(l)
		done <- err
	}()
	a.NoError(l.Close())
	select {
	case err := <-done:
		a.ErrorIs(err, udppath.ErrListenerClosed)
	case <-time.After(3 * time.Second):
		t.Fatal("Accept survived shutdown")
	}
	a.ErrorIs(pc.SetDeadline(time.Time{}), net.ErrClosed)
}

func TestBrokerKCPVerification(t *testing.T) {
	client, server := freshKey(t), freshKey(t)
	a := require.New(t)
	id := client.Identity()
	fp, err := id.PeerFingerprint()
	a.NoError(err)
	raw, err := id.MarshalBinary()
	a.NoError(err)
	other, err := freshKey(t).Identity().MarshalBinary()
	a.NoError(err)
	classical, err := attest.NewPublicIdentity(other[2:34], raw[34:])
	a.NoError(err)
	pq, err := attest.NewPublicIdentity(raw[2:34], other[34:])
	a.NoError(err)
	var e expectations
	for _, tc := range []struct {
		name   string
		expect expectations
		allow  bool
	}{
		{"both", e.withPeers(id).withDigest(fp), true},
		{"classical", e.withPeers(classical), false},
		{"post-quantum", e.withPeers(pq), false},
		{"zero digest", e.withDigest([32]byte{}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			from, accept := brokerKCPPair(t, listenerMatch(tc.expect))
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			c, first, err := testPolicy(client, server.Identity()).start(ctx)
			a.NoError(err)
			defer c.discard()
			a.NoError(writeFrame(from, first))
			got := accept()
			p := testPolicy(server, id)
			p.path = got.path
			var calls atomic.Int32
			p.verify = func(_ context.Context, q comparison) error {
				calls.Add(1)
				if q.candidate != id {
					return ErrVerification
				}
				return nil
			}
			pool := newAdmission(initialBudgets())
			defer pool.shutdown()
			slot, err := pool.enter(ctx, incoming{wire: got.wire, policy: p, start: got.start})
			a.NoError(err)
			a.True(slot.counted)
			req := request{mode: wantNew}
			done := make(chan liveResult, 1)
			go func() { done <- slot.listenOnce(req, decision{outcome: newSession}) }()
			v, err := authenticateServer(from, c)
			a.NoError(err)
			defer v.h.discard()
			auth, err := v.initiate(req)
			a.NoError(err)
			a.NoError(writeFrame(from, auth))
			var result liveResult
			select {
			case result = <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if result.keys != nil {
				defer result.keys.discard()
			}
			pins := p.pins.(*memoryPins)
			if !tc.allow {
				a.ErrorIs(result.err, ErrPeerKeyMismatch)
				a.Nil(result.keys)
				a.Zero(calls.Load())
				a.Zero(pins.writes)
				return
			}
			a.NoError(result.err)
			a.Equal(int32(1), calls.Load())
			a.Equal(1, pins.writes)
			wire, err := readAuth(from, confirm)
			a.NoError(err)
			_, err = v.h.open(confirm, wire)
			a.NoError(err)
			keys, err := v.h.derive()
			a.NoError(err)
			defer keys.discard()
			a.Equal(keys.id, result.keys.id)
			a.Equal(keys.final, result.keys.final)
		})
	}
}
