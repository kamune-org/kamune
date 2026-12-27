package broker

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/invitation"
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
	c, s := recordsAtV3(t, e.route, e.route.local, &clockV3{source: time.Now})
	return punchChannelV3{e, n, c, s, addrPolicyV3(t, true, "192.0.2.1/25")}
}

// Only the test goroutine consumes deliveries and dispatches paths.
// The simulated broker's operation is input to the record encoder.
// Path consumers use the local registration after acceptance.
type punchAttemptV3 struct {
	ch         punchChannelV3
	owner      timingOwnerV3
	reply      v3Operation
	delivery   v3Delivery
	dispatches int
}

func (ch punchChannelV3) begin(t testing.TB, role, id byte, peer netip.AddrPort, discovery time.Time, use byte) *punchAttemptV3 {
	t.Helper()
	a := require.New(t)
	c := ch.client.ch
	assoc, op := matchStateV3(ch.client, ch.policy, ch.e.route.local, peer, role)
	reg := assoc.register
	reg.rid.value[0] = id
	op.match = punchFixtureV3(id).match
	if role == v3Listen {
		op.ref = punchFixtureV3(id).ref
		op.create, op.operation = uint64(id), uint64(id)
		reg.v3Tuple = op.v3Tuple
	}
	var link invitation.Window
	if use == v3Once {
		at := time.Now()
		created := uint64(at.Unix())
		reg.use, reg.created, reg.expiry = use, created, created+1
		op.instance, op.expiry = v3Instance{value: [16]byte{id}}, reg.expiry
		var err error
		link, err = invitation.StartWindow(at, created, reg.expiry)
		a.NoError(err)
		if role == v3Dial {
			reg.instance = op.instance
			a.NoError(link.Bind(at, reg.instance.value, reg.expiry))
		}
	}
	c.mu.Lock()
	r, err := c.registration(time.Now(), reg, ch.policy, link, discovery)
	c.mu.Unlock()
	a.NoError(err)
	return &punchAttemptV3{
		ch: ch, reply: op, owner: timingOwnerV3{client: ch.client, reg: r},
	}
}

func (p *punchAttemptV3) inject(t testing.TB, op v3Operation) []byte {
	t.Helper()
	route := p.ch.e.route
	body, err := op.encode(v3S2C, p.owner.reg.assoc.register.use)
	require.New(t).NoError(err)
	raw := sealV3(t, p.ch.service, body)
	p.ch.n.Inject(route.remote, route.local, raw)
	return raw
}

func (p *punchAttemptV3) receive(t testing.TB) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	d, err := p.ch.e.readBroker(ctx)
	if err != nil {
		return err
	}
	if d.from != p.ch.e.route.remote {
		return errV3Source
	}
	got, err := p.owner.receive(d.data, nil)
	if err == nil && !got.accepted.IsZero() {
		require.New(t).Zero(p.delivery)
		p.delivery = got
	}
	return err
}

func (p *punchAttemptV3) take() (v3Delivery, error) {
	d := p.delivery
	p.delivery = v3Delivery{}
	if p.owner.blocked || d.accepted.IsZero() {
		return v3Delivery{}, errV3Closed
	}
	a := &p.owner.reg.assoc
	if !a.addresses.permits(a.self, a.peer) {
		return v3Delivery{}, errV3Destination
	}
	p.dispatches++
	return d, nil
}

func (p *punchAttemptV3) dial(ctx context.Context) (*udppath.Path, error) {
	d, err := p.take()
	if err != nil {
		return nil, err
	}
	return udppath.DialBroker(ctx, p.ch.e.PacketConn(), p.owner.reg.assoc.peer, d.accepted, d.discovery)
}

func (p *punchAttemptV3) admit(server *udppath.BrokerListener[punchSnapshotV3], slot udppath.BrokerSlot, snapshot punchSnapshotV3) error {
	d, err := p.take()
	if err != nil {
		return err
	}
	end := d.accepted.Add(10 * time.Second)
	if !d.discovery.IsZero() && d.discovery.Before(end) {
		end = d.discovery
	}
	listen := &p.owner.reg.assoc
	snapshot.ref, snapshot.match, snapshot.role = listen.ref, listen.match, listen.register.role
	if err := server.Install(slot, listen.peer, d.accepted, end, snapshot); err != nil {
		return err
	}
	pc := p.ch.e.PacketConn()
	if bound := time.Now().Add(time.Second); bound.Before(end) {
		end = bound
	}
	if err := pc.SetWriteDeadline(end); err != nil {
		return err
	}
	defer func() { _ = pc.SetWriteDeadline(time.Time{}) }()
	dst, ok := slot.TakeKick()
	if !ok {
		return udppath.ErrBrokerMatch
	}
	_, err = pc.WriteTo([]byte{0}, net.UDPAddrFromAddrPort(dst))
	return err
}

func (ch punchChannelV3) checked(t testing.TB, role, id byte, peer netip.AddrPort) *punchAttemptV3 {
	t.Helper()
	a := require.New(t)
	p := ch.begin(t, role, id, peer, time.Time{}, v3Reuse)
	for _, dest := range []string{"192.0.2.127:2000", "100.64.0.2:2000", "127.0.0.1:2000"} {
		bad := p.reply
		bad.peer = netip.MustParseAddrPort(dest)
		p.inject(t, bad)
		a.ErrorIs(p.receive(t), errV3Destination)
		a.Zero(p.delivery)
	}
	wire := p.inject(t, p.reply)
	a.NoError(p.receive(t))
	at := p.delivery.accepted
	a.Equal(time.Now(), at)
	// Replaying a packet and retrying an operation are distinct.
	ch.n.Inject(ch.e.route.remote, ch.e.route.local, wire)
	a.ErrorIs(p.receive(t), errV3Replay)
	time.Sleep(100 * time.Millisecond)
	p.inject(t, p.reply)
	a.ErrorIs(p.receive(t), errV3Closed)
	a.Equal(at, p.delivery.accepted)
	return p
}

func (ch punchChannelV3) admit(t testing.TB, server *udppath.BrokerListener[punchSnapshotV3], id byte, peer netip.AddrPort) v3Match {
	t.Helper()
	a := require.New(t)
	slot := server.Route().Begin()
	p := ch.checked(t, v3Listen, id, peer)
	snapshot := punchFixtureV3(id)
	a.NoError(p.admit(server, slot, snapshot))
	p.inject(t, p.reply)
	a.ErrorIs(p.receive(t), errV3Closed)
	a.ErrorIs(p.admit(server, slot, snapshot), errV3Closed)
	a.Equal(1, p.dispatches)
	return p.owner.reg.assoc.match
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
		a.Equal(match, dial.owner.reg.assoc.match)
		_, _, h, _, _ := wireV3(t)
		n.Inject(serverAddrV3, clientAddrV3, h.b[:])
		ctx, cancel := context.WithCancel(t.Context())
		p, err := dial.dial(ctx)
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
		a.Equal(match, second.owner.reg.assoc.match)
		p2, err := second.dial(t.Context())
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

// Test with the actual endpoint reader queued before expiry. Neither
// the datagram's arrival nor a pending dispatch reserves more time.
func TestV3EndpointQueuedDelivery(t *testing.T) {
	for _, role := range []byte{v3Listen, v3Dial} {
		side := map[byte]string{v3Listen: "listen", v3Dial: "dial"}[role]
		for _, event := range []string{"wait", "discovery", "cancel", "supersede", "punch", "short punch"} {
			t.Run(side+"/"+event, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					queuedDeliveryV3(t, role, event)
				})
			})
		}
	}
}

func queuedDeliveryV3(t *testing.T, role byte, event string) {
	t.Helper()
	a := require.New(t)
	n := udptest.New()
	e := memoryEndpointV3(t, n, clientAddrV3)
	defer e.Close()
	var writes atomic.Int32
	n.SetFilter(func(from, _ netip.AddrPort, _ []byte) int {
		if from == e.route.local {
			writes.Add(1)
		}
		return 1
	})
	var server *udppath.BrokerListener[punchSnapshotV3]
	var slot udppath.BrokerSlot
	if role == v3Listen {
		var err error
		server, err = udppath.NewBrokerListener[punchSnapshotV3](e.PacketConn(), udppath.Config{})
		a.NoError(err)
		defer server.Close()
		slot = server.Route().Begin()
	}
	ch := punchChannelForV3(t, n, e)
	var discovery time.Time
	if event == "discovery" || event == "short punch" {
		discovery = time.Now().Add(4 * time.Second)
	}
	p := ch.begin(t, role, 1, otherAddrV3, discovery, v3Reuse)
	if event == "punch" {
		ack := v3Operation{
			kind: v3Registered, v3Tuple: p.reply.v3Tuple,
			ref: p.reply.ref, self: p.reply.self, lease: 20,
		}
		p.inject(t, ack)
		a.NoError(p.receive(t))
		a.Zero(p.delivery)
		// Commit at 19 and process at 21 after losing renewal.
		time.Sleep(19 * time.Second)
	}
	p.inject(t, p.reply)
	synctest.Wait()
	e.mu.Lock()
	queued := e.broker.count
	e.mu.Unlock()
	a.Equal(1, queued)

	switch event {
	case "wait", "discovery":
		time.Sleep(time.Until(p.owner.reg.wait))
		a.ErrorIs(p.receive(t), errV3Expired)
	case "cancel":
		p.owner.reg.stop()
		a.ErrorIs(p.receive(t), errV3Closed)
	case "supersede":
		a.NoError(p.receive(t))
		p.owner.blocked = true
	case "punch", "short punch":
		if event == "punch" {
			time.Sleep(2 * time.Second)
			a.True(time.Now().After(p.owner.reg.lease))
		}
		a.NoError(p.receive(t))
		end := p.delivery.accepted.Add(10 * time.Second)
		cause := udppath.ErrPunchExhausted
		if event == "short punch" {
			end, cause = discovery, context.DeadlineExceeded
		}
		time.Sleep(time.Until(end) - 25*time.Millisecond)
		p.inject(t, p.reply)
		a.ErrorIs(p.receive(t), errV3Closed)
		if role == v3Dial {
			// No listener. Even after a fresh record only the last
			// 25 ms remain for HELLO and there is no time to retry.
			path, err := p.dial(t.Context())
			a.ErrorIs(err, cause)
			a.Nil(path)
			a.Equal(int32(1), writes.Load())
		} else {
			time.Sleep(time.Until(end))
			a.ErrorIs(p.admit(server, slot, punchFixtureV3(1)), udppath.ErrBrokerMatch)
			a.Zero(writes.Load())
			_, allowed := slot.TakeKick()
			a.False(allowed)
		}
		a.Equal(end, time.Now())
		a.Equal(1, p.dispatches)
		return
	}
	if role == v3Dial {
		path, err := p.dial(t.Context())
		a.ErrorIs(err, errV3Closed)
		a.Nil(path)
	} else {
		a.ErrorIs(p.admit(server, slot, punchFixtureV3(1)), errV3Closed)
		_, allowed := slot.TakeKick()
		a.False(allowed)
	}
	a.Zero(p.dispatches)
	a.Zero(writes.Load())
}

func TestV3EndpointInvitationHandoff(t *testing.T) {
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
		slot := server.Route().Begin()
		expected := punchFixtureV3(1)
		expected.generation = [32]byte{}
		listen := punchChannelForV3(t, n, s).begin(t, v3Listen, 1, clientAddrV3, time.Time{}, v3Once)
		dial := punchChannelForV3(t, n, c).begin(t, v3Dial, 1, otherAddrV3, time.Time{}, v3Once)
		for _, p := range []*punchAttemptV3{listen, dial} {
			p.inject(t, p.reply)
			a.NoError(p.receive(t))
			a.Equal(time.Now(), p.delivery.accepted)
		}
		start := listen.delivery.accepted
		// A one-second invitation ended. Both sides already accepted.
		time.Sleep(2 * time.Second)
		a.Greater(time.Now().Unix(), int64(listen.reply.expiry))
		a.NoError(listen.admit(server, slot, expected))
		path, err := dial.dial(t.Context())
		a.NoError(err)
		defer path.Close()
		_, err = path.WriteTo([]byte{1}, nil)
		a.NoError(err)
		peer, snapshot, err := server.Accept()
		a.NoError(err)
		defer peer.Close()
		a.Equal(expected, snapshot)
		a.Less(time.Since(start), 10*time.Second)
		dial.inject(t, dial.reply)
		a.ErrorIs(dial.receive(t), errV3Closed)
		again, err := dial.dial(t.Context())
		a.ErrorIs(err, errV3Closed)
		a.Nil(again)
		a.Equal(1, dial.dispatches)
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
