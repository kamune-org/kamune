package broker

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func memoryDriverV3(t testing.TB, network *udptest.Net, s *serviceDriverV3, addr netip.AddrPort, role byte) *clientDriverV3 {
	t.Helper()
	e := memoryEndpointV3(t, network, addr)
	t.Cleanup(func() { _ = e.Close() })
	return driverV3(t, e, s.v3SetupService, role)
}

// Only synthetic permissions. Dial discovery starts before setup.
type connectedV3 struct {
	*clientDriverV3
	owner     *v3ClientOwner
	discovery time.Time
}

func connectV3(t testing.TB, d *clientDriverV3) connectedV3 {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), v3SetupBudget)
	defer cancel()
	cutoff := time.Time{}
	if d.role == v3Dial {
		cutoff = time.Now().Add(v3MatchWait)
	}
	o, err := d.connect(ctx)
	require.New(t).NoError(err)
	return connectedV3{d, o, cutoff}
}

func (d connectedV3) register(t testing.TB, reg v3Operation) *v3Handle {
	t.Helper()
	req := ownerPeerV3{owner: d.owner}.intent(t, reg)
	req.discovery = d.discovery
	req.permit.original = req
	h, packet, err := d.owner.begin(req)
	a := require.New(t)
	a.NoError(err)
	a.NoError(d.send(t.Context(), d.discovery, packet))
	return h
}

func (d connectedV3) next(t testing.TB, h *v3Handle, kind byte) v3Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ev, err := d.read(ctx)
	a := require.New(t)
	a.NoError(err)
	a.Same(h, ev.handle)
	a.Equal(kind, ev.response.kind)
	return ev
}

func (d connectedV3) ack(t testing.TB, ev v3Event) {
	t.Helper()
	p, err := d.owner.acknowledge(ev.ack)
	a := require.New(t)
	a.NoError(err)
	a.NoError(d.send(t.Context(), d.discovery, p))
}

func (d connectedV3) step(t testing.TB) {
	t.Helper()
	p, next, err := d.owner.step()
	a := require.New(t)
	a.NoError(err)
	a.Zero(next)
	a.NoError(d.send(t.Context(), d.discovery, p))
}

func TestV3RoundTripUDP(t *testing.T) {
	a := require.New(t)
	sock := loopbackV3(t)
	local := addressOfV3(t, sock)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	signer := deploymentV3(t).Broker()
	go func() { done <- Serve(ctx, sock, signer, 20*time.Second) }()
	t.Cleanup(func() {
		stop()
		a.ErrorIs(<-done, context.Canceled)
	})
	open := func(role byte) connectedV3 {
		e, err := newEndpointV3(loopbackV3(t), local)
		a.NoError(err)
		t.Cleanup(func() { _ = e.Close() })
		return connectV3(t, driverV3(t, e, &v3SetupService{local: local}, role))
	}
	l, d := open(v3Listen), open(v3Dial)
	_, _, limits := serviceCapsV3()
	a.Equal(limits, l.owner.c.limits)
	a.NotEqual(l.owner.c.id, d.owner.c.id)
	a.NotEqual(l.endpoint.route.socket, d.endpoint.route.socket)
	first := listenerV3(1)
	h := l.register(t, first)
	grant := l.next(t, h, v3Registered)
	a.Equal(l.endpoint.route.local, grant.response.self)
	a.NoError(l.owner.cancel(h))
	l.step(t)
	l.next(t, h, v3Withdrawn)
	a.NoError(<-h.settled)

	// The physical sockets may exercise signaling over loopback. A
	// validated match must still pass the production destination rule.
	op := listenerV3(2)
	l.next(t, l.register(t, op), v3Registered)
	op.role = v3Dial
	d.register(t, op)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for _, endpoint := range []connectedV3{l, d} {
		ev, err := endpoint.read(ctx)
		a.ErrorIs(err, errV3Destination)
		a.Zero(ev)
	}
	d.shutdown()
	a.NoError(d.endpoint.Close())
	_, err := d.connect(ctx)
	a.ErrorIs(err, errV3Closed)
	a.Nil(d.owner.c.keys)
	// Ending the dial did not take the shared listener or path down.
	a.Same(l.owner, connectV3(t, l.clientDriverV3).owner)
	pc := l.endpoint.PacketConn()
	other := loopbackV3(t)
	payload := []byte("independent path")
	_, err = other.WriteTo(payload, pc.LocalAddr())
	a.NoError(err)
	a.NoError(pc.SetReadDeadline(time.Now().Add(time.Second)))
	receivedV3(t, pc, addressOfV3(t, other), payload)
}

// Drop one datagram of every setup flight, including one fragment
// from each direction. The remaining fragments arrive first. Include
// unrelated traffic before and during reassembly on the same socket.
func TestV3RoundTripSetupLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		d := memoryDriverV3(t, n, s, clientAddrV3, v3Listen)
		var mu sync.Mutex
		var counts [v3Record + 1]int
		var original [v3Record + 1][]byte
		var changed bool
		n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			p, err := parseV3(raw)
			if err != nil {
				return 1
			}
			k := p.kind
			if k == v3Client && raw[v3COffset-4] != 0 ||
				k == v3Server && raw[v3SOffset-4] != 0 {
				return 1
			}
			mu.Lock()
			defer mu.Unlock()
			if k == v3Server && (from != serverAddrV3 ||
				!bytes.Equal(raw[6:v3Header], original[v3Probe][6:v3Header])) {
				return 1
			}
			counts[k]++
			if counts[k] == 1 {
				original[k] = bytes.Clone(raw)
				return 0
			}
			if k != v3Cookie && !bytes.Equal(original[k], raw) {
				changed = true
			}
			return 1
		})
		at := time.Now()
		result := make(chan error, 1)
		go func() {
			_, err := d.connect(t.Context())
			result <- err
		}()
		synctest.Wait()
		// Wait through the first three probes and first S flight.
		time.Sleep(2600 * time.Millisecond)
		synctest.Wait()
		mu.Lock()
		old := bytes.Clone(original[v3Server])
		mu.Unlock()
		a.NotEmpty(old)
		n.Inject(otherAddrV3, clientAddrV3, old)
		old[6] ^= 1
		n.Inject(serverAddrV3, clientAddrV3, old)
		n.Inject(serverAddrV3, clientAddrV3, append(old, make([]byte, readBufSize)...))
		path := []byte("peer datagram during setup")
		n.Inject(otherAddrV3, clientAddrV3, path)
		receivedV3(t, d.endpoint.PacketConn(), otherAddrV3, path)
		a.NoError(<-result)
		elapsed := time.Since(at)
		a.GreaterOrEqual(elapsed, 4500*time.Millisecond)
		a.Less(elapsed, v3SetupBudget)
		a.EqualValues(2, d.endpoint.stats().invalidBroker)
		a.False(changed)
		a.Equal(3, counts[v3Probe])
		a.Equal(2, counts[v3Cookie])
		a.Equal(3, counts[v3Client])
		a.Equal(2, counts[v3Server])
		a.Equal(3, counts[v3Confirm])
		a.Equal(2, counts[v3Ready])
		n.SetFilter(nil)
		synctest.Wait()
		a.Equal(1, s.counts().channels)
		l := connectV3(t, d)
		l.next(t, l.register(t, listenerV3(1)), v3Registered)
	})
}

func TestV3RoundTripChannels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		l := connectV3(t, memoryDriverV3(t, n, s, clientAddrV3, v3Listen))
		d1 := connectV3(t, memoryDriverV3(t, n, s, otherAddrV3, v3Dial))
		another := netip.AddrPortFrom(otherAddrV3.Addr(), otherAddrV3.Port()+1)
		d2 := connectV3(t, memoryDriverV3(t, n, s, another, v3Dial))
		a.NotEqual(d1.owner.c.id, d2.owner.c.id)
		a.NotEqual(d1.endpoint.route.socket, d2.endpoint.route.socket)
		_, err := d1.connect(t.Context())
		a.ErrorIs(err, errV3Closed)
		a.Same(l.owner, connectV3(t, l.clientDriverV3).owner)

		one := registerV3(1, v3Listen, v3Once)
		one.created = uint64(time.Now().Unix())
		one.expiry = one.created + 60
		h1 := l.register(t, one)
		grant := l.next(t, h1, v3Registered)
		a.NotZero(grant.response.instance)
		reg := listenerV3(3)
		h2 := l.register(t, reg)
		l.next(t, h2, v3Registered)

		dh1 := d1.register(t, redeemV3(one, grant.response, 1))
		reg.role = v3Dial
		dh2 := d2.register(t, reg)
		// The two sends to the service used different sockets. Consume
		// the dial replies in reverse order, each on its own channel.
		m2 := d2.next(t, dh2, v3Matched)
		m1 := d1.next(t, dh1, v3Matched)
		a.Equal(clientAddrV3, m1.response.peer)
		a.Equal(clientAddrV3, m2.response.peer)
		a.NotEqual(m1.response.match, m2.response.match)
		a.Equal(grant.response.instance, m1.response.instance)
		a.Zero(m2.response.instance)
		a.Equal(d1.discovery, m1.delivery.discovery)
		a.Equal(d2.discovery, m2.delivery.discovery)
		d1.ack(t, m1)
		d1.shutdown()
		a.NoError(d1.endpoint.Close())
		a.Nil(d1.owner.c.keys)
		d2.ack(t, m2)
		for _, want := range []struct {
			h     *v3Handle
			other v3Event
			addr  netip.AddrPort
		}{{h1, m1, otherAddrV3}, {h2, m2, another}} {
			event := l.next(t, want.h, v3Matched)
			a.Equal(want.addr, event.response.peer)
			a.Equal(want.other.response.match, event.response.match)
			a.Equal(want.other.response.instance, event.response.instance)
			a.Equal(want.other.response.expiry, event.response.expiry)
			a.Zero(event.delivery.discovery)
			l.ack(t, event)
		}
		synctest.Wait()
		a.Equal(countsV3{entries: 3, channels: 3, matches: 2, history: 4}, s.counts())
		a.Empty(l.owner.live)
		// Channel teardown never claims to have notified the service.
		time.Sleep(121 * time.Second)
		synctest.Wait()
		a.Zero(s.counts())
	})
}

func TestV3RoundTripLostGrantAndAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		l := connectV3(t, memoryDriverV3(t, n, s, clientAddrV3, v3Listen))
		d := connectV3(t, memoryDriverV3(t, n, s, otherAddrV3, v3Dial))
		var delayed []byte
		var fromListener, toListener int
		n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			if from == clientAddrV3 {
				fromListener++
				if fromListener == 3 {
					return 0 // Drop the first ACK.
				}
			}
			if to == clientAddrV3 {
				toListener++
				if toListener == 1 {
					delayed = bytes.Clone(raw)
					return 0
				}
			}
			return 1
		})
		reg := listenerV3(11)
		h := l.register(t, reg)
		synctest.Wait()
		a.NotEmpty(delayed)
		packet, wake, err := l.owner.step()
		a.NoError(err)
		a.Empty(packet.wire)
		time.Sleep(time.Until(wake))
		l.step(t)
		grant := l.next(t, h, v3Registered)
		a.EqualValues(1, grant.response.create)
		reg.role = v3Dial
		dh := d.register(t, reg)
		match := l.next(t, h, v3Matched)
		peer := d.next(t, dh, v3Matched)
		a.Equal(match.response.match, peer.response.match)
		d.ack(t, peer)
		l.ack(t, match)
		synctest.Wait()
		// Register, its retry and one ACK. Only the original operation
		// appears in the listener's journal.
		a.Equal(3, fromListener)
		counts := s.counts()
		a.Equal(2, counts.history)
		a.Equal(1, counts.retries)
		a.Equal(l.owner.c.id, counts.retry)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		dup, err := l.read(ctx)
		a.NoError(err)
		a.NotNil(dup.ack)
		a.Nil(dup.handle)
		a.Zero(dup.delivery)
		a.Zero(dup.response)
		l.ack(t, dup)
		synctest.Wait()
		a.Zero(s.counts().retries)
		n.SetFilter(nil)
		// The old ciphertext can still be inside the replay window. A
		// terminal handle cannot be recreated by a delayed lease grant.
		for _, want := range []error{errV3Association, errV3Replay} {
			n.Inject(serverAddrV3, clientAddrV3, delayed)
			event, err := l.read(ctx)
			a.ErrorIs(err, want)
			a.Zero(event)
		}
		a.Empty(l.owner.live)
		a.NoError(<-h.settled)
		a.NoError(<-dh.settled)
	})
}

type connectionResultV3 struct {
	owner *v3ClientOwner
	err   error
}

func openingResultV3(ctx context.Context, d *clientDriverV3) <-chan connectionResultV3 {
	out := make(chan connectionResultV3, 1)
	go func() {
		o, err := d.connect(ctx)
		out <- connectionResultV3{o, err}
	}()
	return out
}

func TestV3RoundTripWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		l := memoryDriverV3(t, n, s, clientAddrV3, v3Listen)
		n.SetFilter(func(_, _ netip.AddrPort, _ []byte) int { return 0 })
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := openingResultV3(ctx, l)
		synctest.Wait()
		others := make([]<-chan connectionResultV3, v3HandleLimit-1)
		for i := range others {
			others[i] = openingResultV3(t.Context(), l)
		}
		synctest.Wait()
		o, err := l.connect(t.Context())
		a.ErrorIs(err, errV3Limit)
		a.Nil(o)
		cancel()
		canceled := <-first
		a.ErrorIs(canceled.err, context.Canceled)
		a.Nil(canceled.owner)
		n.SetFilter(nil)
		owner := connectV3(t, l).owner
		for _, result := range others {
			got := <-result
			a.NoError(got.err)
			a.Same(owner, got.owner)
		}
		a.Equal(countsV3{entries: 1, channels: 1}, s.counts())
		a.NoError(l.endpoint.Close())
		o, err = l.connect(t.Context())
		a.ErrorIs(err, errV3Trust)
		a.Nil(o)
		a.Nil(owner.c.keys)
	})
}

func TestV3RoundTripAdoption(t *testing.T) {
	for _, what := range []string{"pin", "route", "constraint", "role", "canceled", "unknown"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				n := udptest.New()
				s := serveV3(t, socketV3(t, n, serverAddrV3))
				d := memoryDriverV3(t, n, s, clientAddrV3, v3Listen)
				original := d.approval
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if what == "unknown" {
					d.approval.pin = v3Approval{}.pin
				}
				var ready []byte
				n.SetFilter(func(_, _ netip.AddrPort, raw []byte) int {
					// Change the local decision after the broker has completed
					// its half, before Ready reaches the client reader.
					if raw[5] == v3Ready {
						ready = bytes.Clone(raw)
						d.mu.Lock()
						defer d.mu.Unlock()
						switch what {
						case "pin":
							d.approval.pin = v3Approval{}.pin
						case "route":
							d.approval.route.socket++
						case "constraint":
							d.approval.constrained = true
						case "role":
							d.role = v3Dial
						case "canceled":
							cancel()
						}
					}
					return 1
				})
				o, err := d.connect(ctx)
				a.Nil(o)
				synctest.Wait()
				switch what {
				case "unknown":
					a.ErrorIs(err, errV3Candidate)
					a.Empty(ready)
					a.Zero(s.counts().channels)
				case "canceled":
					a.ErrorIs(err, context.Canceled)
				default:
					a.ErrorIs(err, errV3Trust)
				}
				a.Zero(s.counts().history)
				d.mu.Lock()
				retired := d.round == nil && d.active == nil
				d.approval, d.role = original, v3Listen
				d.mu.Unlock()
				a.True(retired)
				n.SetFilter(nil)
				if what != "unknown" {
					a.NotEmpty(ready)
					a.Equal(1, s.counts().channels)
					n.Inject(serverAddrV3, clientAddrV3, ready)
				}
				// Only an entirely fresh setup may use the restored approval.
				l := connectV3(t, d)
				l.next(t, l.register(t, listenerV3(1)), v3Registered)
				a.Equal(1, s.counts().history)
				d.mu.Lock()
				d.approval.constrained = true
				d.mu.Unlock()
				o, err = d.connect(t.Context())
				a.ErrorIs(err, errV3Trust)
				a.Nil(o)
				a.Nil(l.owner.c.keys)
			})
		})
	}
}

func TestV3RoundTripBlockedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		e, pc, _ := writerV3(t)
		defer e.Close()
		d := driverV3(t, e, s.v3SetupService, v3Listen)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		at := time.Now()
		pending := openingResultV3(ctx, d)
		synctest.Wait()
		cancel()
		a.ErrorIs((<-pending).err, context.Canceled)
		synctest.Wait()
		a.Equal(at, time.Now())
		a.Equal(1, pc.calls)
		o, err := d.connect(t.Context())
		a.Nil(o)
		a.ErrorIs(err, os.ErrDeadlineExceeded)
		a.Equal(time.Second, time.Since(at))
		a.Equal(2, pc.calls)
		// Shutdown also cancels a setup blocked behind a path writer.
		path := pathWriteV3(e)
		pending = openingResultV3(t.Context(), d)
		synctest.Wait()
		d.shutdown()
		a.ErrorIs((<-pending).err, context.Canceled)
		a.Equal(3, pc.calls)
		pc.allow <- struct{}{}
		a.NoError(<-path)
		a.Equal(time.Second, time.Since(at))
		a.Zero(s.counts())
	})
}

func TestV3RoundTripServiceRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		l := connectV3(t, memoryDriverV3(t, n, s, clientAddrV3, v3Listen))
		one := registerV3(1, v3Listen, v3Once)
		one.created = uint64(time.Now().Unix())
		one.expiry = one.created + 60
		h := l.register(t, one)
		grant := l.next(t, h, v3Registered)
		s.shutdown()
		s2 := serveV3(t, socketV3(t, n, serverAddrV3))
		a.NotEqual(s.socket, s2.socket)

		// A datagram to the restarted service has an uncertain outcome.
		req := ownerPeerV3{owner: l.owner}.intent(t, listenerV3(7))
		outstanding, old, err := l.owner.begin(req)
		a.NoError(err)
		a.NoError(l.send(t.Context(), time.Time{}, old))
		synctest.Wait()
		a.Zero(s2.counts())
		l.shutdown()
		a.ErrorIs(<-outstanding.settled, errV3Uncertain)
		a.ErrorIs(<-h.settled, errV3Uncertain)
		a.Nil(l.owner.c.keys)
		path := []byte("same path queue")
		n.Inject(otherAddrV3, clientAddrV3, path)
		// Explicit local recovery reuses the reader after the old
		// owner stops. No registration or invitation is restored.
		fresh := connectV3(t, driverV3(t, l.endpoint, s2.v3SetupService, v3Listen))
		a.NotEqual(l.owner.c.id, fresh.owner.c.id)
		a.Empty(fresh.owner.live)
		a.ErrorIs(fresh.send(t.Context(), time.Time{}, old), errV3Source)
		_, _, err = fresh.owner.begin(req)
		a.ErrorIs(err, errV3Trust)
		n.Inject(clientAddrV3, serverAddrV3, old.wire)
		receivedV3(t, fresh.endpoint.PacketConn(), otherAddrV3, path)
		synctest.Wait()
		a.Equal(countsV3{entries: 1, channels: 1}, s2.counts())

		d := connectV3(t, memoryDriverV3(t, n, s2, otherAddrV3, v3Dial))
		dh := d.register(t, redeemV3(one, grant.response, 1))
		a.EqualValues(v3Unavailable, d.next(t, dh, v3Refused).decision.reason)
		a.ErrorIs(<-dh.settled, errV3Denied)
		// Supply a fresh synthetic permission on the new channel.
		fresh.next(t, fresh.register(t, listenerV3(7)), v3Registered)
		a.Equal(1, s2.counts().waiting)
	})
}
