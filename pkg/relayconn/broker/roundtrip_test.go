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

func memoryDriver(t testing.TB, network *udptest.Net, s *serviceDriver, addr netip.AddrPort, role byte) *clientDriver {
	t.Helper()
	e := memoryEndpoint(t, network, addr)
	t.Cleanup(func() { _ = e.Close() })
	return driver(t, e, s.setupService, role)
}

// Only synthetic permissions. Dial discovery starts before setup.
type connected struct {
	*clientDriver
	owner     *clientOwner
	discovery time.Time
}

func connect(t testing.TB, d *clientDriver) connected {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), setupBudget)
	defer cancel()
	cutoff := time.Time{}
	if d.role == roleDial {
		cutoff = time.Now().Add(matchWait)
	}
	o, err := d.connect(ctx)
	require.New(t).NoError(err)
	return connected{d, o, cutoff}
}

func (d connected) register(t testing.TB, reg operation) *registrationHandle {
	t.Helper()
	req := ownerPeer{owner: d.owner}.intent(t, reg)
	req.discovery = d.discovery
	req.permit.original = req
	h, packet, err := d.owner.begin(req)
	a := require.New(t)
	a.NoError(err)
	a.NoError(d.send(t.Context(), d.discovery, packet))
	return h
}

func (d connected) next(t testing.TB, h *registrationHandle, kind byte) channelEvent {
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

func (d connected) ack(t testing.TB, ev channelEvent) {
	t.Helper()
	p, err := d.owner.acknowledge(ev.ack)
	a := require.New(t)
	a.NoError(err)
	a.NoError(d.send(t.Context(), d.discovery, p))
}

func (d connected) step(t testing.TB) {
	t.Helper()
	p, next, err := d.owner.step()
	a := require.New(t)
	a.NoError(err)
	a.Zero(next)
	a.NoError(d.send(t.Context(), d.discovery, p))
}

func TestRoundTripUDP(t *testing.T) {
	a := require.New(t)
	sock := loopback(t)
	local := addressOf(t, sock)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	signer := testDeployment(t).Broker()
	go func() { done <- Serve(ctx, sock, signer, 20*time.Second) }()
	t.Cleanup(func() {
		stop()
		a.ErrorIs(<-done, context.Canceled)
	})
	open := func(role byte) connected {
		e, err := newEndpoint(loopback(t), local)
		a.NoError(err)
		t.Cleanup(func() { _ = e.Close() })
		return connect(t, driver(t, e, &setupService{local: local}, role))
	}
	l, d := open(roleListen), open(roleDial)
	_, _, limits := serviceCaps()
	a.Equal(limits, l.owner.c.limits)
	a.NotEqual(l.owner.c.id, d.owner.c.id)
	a.NotEqual(l.endpoint.route.socket, d.endpoint.route.socket)
	first := testListener(1)
	h := l.register(t, first)
	grant := l.next(t, h, opRegistered)
	a.Equal(l.endpoint.route.local, grant.response.self)
	a.NoError(l.owner.cancel(h))
	l.step(t)
	l.next(t, h, opWithdrawn)
	a.NoError(<-h.settled)

	// The physical sockets may exercise signaling over loopback. A
	// validated match must still pass the production destination rule.
	op := testListener(2)
	l.next(t, l.register(t, op), opRegistered)
	op.role = roleDial
	d.register(t, op)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for _, endpoint := range []connected{l, d} {
		ev, err := endpoint.read(ctx)
		a.ErrorIs(err, errDestination)
		a.Zero(ev)
	}
	d.shutdown()
	a.NoError(d.endpoint.Close())
	_, err := d.connect(ctx)
	a.ErrorIs(err, errClosed)
	a.Nil(d.owner.c.keys)
	// Ending the dial did not take the shared listener or path down.
	a.Same(l.owner, connect(t, l.clientDriver).owner)
	pc := l.endpoint.PacketConn()
	other := loopback(t)
	payload := []byte("independent path")
	_, err = other.WriteTo(payload, pc.LocalAddr())
	a.NoError(err)
	a.NoError(pc.SetReadDeadline(time.Now().Add(time.Second)))
	received(t, pc, addressOf(t, other), payload)
}

// Drop one datagram of every setup flight, including one fragment
// from each direction. The remaining fragments arrive first. Include
// unrelated traffic before and during reassembly on the same socket.
func TestRoundTripSetupLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		d := memoryDriver(t, n, s, clientAddr, roleListen)
		var mu sync.Mutex
		var counts [kindRecord + 1]int
		var original [kindRecord + 1][]byte
		var changed bool
		n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			p, err := parse(raw)
			if err != nil {
				return 1
			}
			k := p.kind
			if k == kindClient && raw[clientOffset-4] != 0 ||
				k == kindServer && raw[serverOffset-4] != 0 {
				return 1
			}
			mu.Lock()
			defer mu.Unlock()
			if k == kindServer && (from != serverAddr ||
				!bytes.Equal(raw[6:headerSize], original[kindProbe][6:headerSize])) {
				return 1
			}
			counts[k]++
			if counts[k] == 1 {
				original[k] = bytes.Clone(raw)
				return 0
			}
			if k != kindCookie && !bytes.Equal(original[k], raw) {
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
		old := bytes.Clone(original[kindServer])
		mu.Unlock()
		a.NotEmpty(old)
		n.Inject(otherAddr, clientAddr, old)
		old[6] ^= 1
		n.Inject(serverAddr, clientAddr, old)
		n.Inject(serverAddr, clientAddr, append(old, make([]byte, readBufSize)...))
		path := []byte("peer datagram during setup")
		n.Inject(otherAddr, clientAddr, path)
		received(t, d.endpoint.PacketConn(), otherAddr, path)
		a.NoError(<-result)
		elapsed := time.Since(at)
		a.GreaterOrEqual(elapsed, 4500*time.Millisecond)
		a.Less(elapsed, setupBudget)
		a.EqualValues(2, d.endpoint.stats().invalidBroker)
		a.False(changed)
		a.Equal(3, counts[kindProbe])
		a.Equal(2, counts[kindCookie])
		a.Equal(3, counts[kindClient])
		a.Equal(2, counts[kindServer])
		a.Equal(3, counts[kindConfirm])
		a.Equal(2, counts[kindReady])
		n.SetFilter(nil)
		synctest.Wait()
		a.Equal(1, s.counts().channels)
		l := connect(t, d)
		l.next(t, l.register(t, testListener(1)), opRegistered)
	})
}

func TestRoundTripChannels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		l := connect(t, memoryDriver(t, n, s, clientAddr, roleListen))
		d1 := connect(t, memoryDriver(t, n, s, otherAddr, roleDial))
		another := netip.AddrPortFrom(otherAddr.Addr(), otherAddr.Port()+1)
		d2 := connect(t, memoryDriver(t, n, s, another, roleDial))
		a.NotEqual(d1.owner.c.id, d2.owner.c.id)
		a.NotEqual(d1.endpoint.route.socket, d2.endpoint.route.socket)
		_, err := d1.connect(t.Context())
		a.ErrorIs(err, errClosed)
		a.Same(l.owner, connect(t, l.clientDriver).owner)

		one := testRegister(1, roleListen, useOnce)
		one.created = uint64(time.Now().Unix())
		one.expiry = one.created + 60
		h1 := l.register(t, one)
		grant := l.next(t, h1, opRegistered)
		a.NotZero(grant.response.instance)
		reg := testListener(3)
		h2 := l.register(t, reg)
		l.next(t, h2, opRegistered)

		dh1 := d1.register(t, redeem(one, grant.response, 1))
		reg.role = roleDial
		dh2 := d2.register(t, reg)
		// The two sends to the service used different sockets. Consume
		// the dial replies in reverse order, each on its own channel.
		m2 := d2.next(t, dh2, opMatched)
		m1 := d1.next(t, dh1, opMatched)
		a.Equal(clientAddr, m1.response.peer)
		a.Equal(clientAddr, m2.response.peer)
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
			h     *registrationHandle
			other channelEvent
			addr  netip.AddrPort
		}{{h1, m1, otherAddr}, {h2, m2, another}} {
			event := l.next(t, want.h, opMatched)
			a.Equal(want.addr, event.response.peer)
			a.Equal(want.other.response.match, event.response.match)
			a.Equal(want.other.response.instance, event.response.instance)
			a.Equal(want.other.response.expiry, event.response.expiry)
			a.Zero(event.delivery.discovery)
			l.ack(t, event)
		}
		synctest.Wait()
		a.Equal(serviceCounts{entries: 3, channels: 3, matches: 2, history: 4}, s.counts())
		a.Empty(l.owner.live)
		// Channel teardown never claims to have notified the service.
		time.Sleep(121 * time.Second)
		synctest.Wait()
		a.Zero(s.counts())
	})
}

func TestRoundTripLostGrantAndAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		l := connect(t, memoryDriver(t, n, s, clientAddr, roleListen))
		d := connect(t, memoryDriver(t, n, s, otherAddr, roleDial))
		var delayed []byte
		var fromListener, toListener int
		n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
			if from == clientAddr {
				fromListener++
				if fromListener == 3 {
					return 0 // Drop the first ACK.
				}
			}
			if to == clientAddr {
				toListener++
				if toListener == 1 {
					delayed = bytes.Clone(raw)
					return 0
				}
			}
			return 1
		})
		reg := testListener(11)
		h := l.register(t, reg)
		synctest.Wait()
		a.NotEmpty(delayed)
		packet, wake, err := l.owner.step()
		a.NoError(err)
		a.Empty(packet.wire)
		time.Sleep(time.Until(wake))
		l.step(t)
		grant := l.next(t, h, opRegistered)
		a.EqualValues(1, grant.response.create)
		reg.role = roleDial
		dh := d.register(t, reg)
		match := l.next(t, h, opMatched)
		peer := d.next(t, dh, opMatched)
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
		for _, want := range []error{errAssociation, errReplay} {
			n.Inject(serverAddr, clientAddr, delayed)
			event, err := l.read(ctx)
			a.ErrorIs(err, want)
			a.Zero(event)
		}
		a.Empty(l.owner.live)
		a.NoError(<-h.settled)
		a.NoError(<-dh.settled)
	})
}

type connectionResult struct {
	owner *clientOwner
	err   error
}

func openingResult(ctx context.Context, d *clientDriver) <-chan connectionResult {
	out := make(chan connectionResult, 1)
	go func() {
		o, err := d.connect(ctx)
		out <- connectionResult{o, err}
	}()
	return out
}

func TestRoundTripWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		l := memoryDriver(t, n, s, clientAddr, roleListen)
		n.SetFilter(func(_, _ netip.AddrPort, _ []byte) int { return 0 })
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := openingResult(ctx, l)
		synctest.Wait()
		others := make([]<-chan connectionResult, handleLimit-1)
		for i := range others {
			others[i] = openingResult(t.Context(), l)
		}
		synctest.Wait()
		o, err := l.connect(t.Context())
		a.ErrorIs(err, errLimit)
		a.Nil(o)
		cancel()
		canceled := <-first
		a.ErrorIs(canceled.err, context.Canceled)
		a.Nil(canceled.owner)
		n.SetFilter(nil)
		owner := connect(t, l).owner
		for _, result := range others {
			got := <-result
			a.NoError(got.err)
			a.Same(owner, got.owner)
		}
		a.Equal(serviceCounts{entries: 1, channels: 1}, s.counts())
		a.NoError(l.endpoint.Close())
		o, err = l.connect(t.Context())
		a.ErrorIs(err, errTrust)
		a.Nil(o)
		a.Nil(owner.c.keys)
	})
}

func TestRoundTripAdoption(t *testing.T) {
	for _, what := range []string{"pin", "route", "constraint", "role", "canceled", "unknown"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				n := udptest.New()
				s := serve(t, testSocket(t, n, serverAddr))
				d := memoryDriver(t, n, s, clientAddr, roleListen)
				original := d.approval
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if what == "unknown" {
					d.approval.pin = setupApproval{}.pin
				}
				var ready []byte
				n.SetFilter(func(_, _ netip.AddrPort, raw []byte) int {
					// Change the local decision after the broker has completed
					// its half, before Ready reaches the client reader.
					if raw[5] == kindReady {
						ready = bytes.Clone(raw)
						d.mu.Lock()
						defer d.mu.Unlock()
						switch what {
						case "pin":
							d.approval.pin = setupApproval{}.pin
						case "route":
							d.approval.route.socket++
						case "constraint":
							d.approval.constrained = true
						case "role":
							d.role = roleDial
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
					a.ErrorIs(err, errCandidate)
					a.Empty(ready)
					a.Zero(s.counts().channels)
				case "canceled":
					a.ErrorIs(err, context.Canceled)
				default:
					a.ErrorIs(err, errTrust)
				}
				a.Zero(s.counts().history)
				d.mu.Lock()
				retired := d.round == nil && d.active == nil
				d.approval, d.role = original, roleListen
				d.mu.Unlock()
				a.True(retired)
				n.SetFilter(nil)
				if what != "unknown" {
					a.NotEmpty(ready)
					a.Equal(1, s.counts().channels)
					n.Inject(serverAddr, clientAddr, ready)
				}
				// Only an entirely fresh setup may use the restored approval.
				l := connect(t, d)
				l.next(t, l.register(t, testListener(1)), opRegistered)
				a.Equal(1, s.counts().history)
				d.mu.Lock()
				d.approval.constrained = true
				d.mu.Unlock()
				o, err = d.connect(t.Context())
				a.ErrorIs(err, errTrust)
				a.Nil(o)
				a.Nil(l.owner.c.keys)
			})
		})
	}
}

func TestRoundTripBlockedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		e, pc, _ := writer(t)
		defer e.Close()
		d := driver(t, e, s.setupService, roleListen)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		at := time.Now()
		pending := openingResult(ctx, d)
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
		path := pathWrite(e)
		pending = openingResult(t.Context(), d)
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

func TestRoundTripServiceRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		l := connect(t, memoryDriver(t, n, s, clientAddr, roleListen))
		one := testRegister(1, roleListen, useOnce)
		one.created = uint64(time.Now().Unix())
		one.expiry = one.created + 60
		h := l.register(t, one)
		grant := l.next(t, h, opRegistered)
		s.shutdown()
		s2 := serve(t, testSocket(t, n, serverAddr))
		a.NotEqual(s.socket, s2.socket)

		// A datagram to the restarted service has an uncertain outcome.
		req := ownerPeer{owner: l.owner}.intent(t, testListener(7))
		outstanding, old, err := l.owner.begin(req)
		a.NoError(err)
		a.NoError(l.send(t.Context(), time.Time{}, old))
		synctest.Wait()
		a.Zero(s2.counts())
		l.shutdown()
		a.ErrorIs(<-outstanding.settled, errUncertain)
		a.ErrorIs(<-h.settled, errUncertain)
		a.Nil(l.owner.c.keys)
		path := []byte("same path queue")
		n.Inject(otherAddr, clientAddr, path)
		// Explicit local recovery reuses the reader after the old
		// owner stops. No registration or invitation is restored.
		fresh := connect(t, driver(t, l.endpoint, s2.setupService, roleListen))
		a.NotEqual(l.owner.c.id, fresh.owner.c.id)
		a.Empty(fresh.owner.live)
		a.ErrorIs(fresh.send(t.Context(), time.Time{}, old), errSource)
		_, _, err = fresh.owner.begin(req)
		a.ErrorIs(err, errTrust)
		n.Inject(clientAddr, serverAddr, old.wire)
		received(t, fresh.endpoint.PacketConn(), otherAddr, path)
		synctest.Wait()
		a.Equal(serviceCounts{entries: 1, channels: 1}, s2.counts())

		d := connect(t, memoryDriver(t, n, s2, otherAddr, roleDial))
		dh := d.register(t, redeem(one, grant.response, 1))
		a.EqualValues(unavailable, d.next(t, dh, opRefused).decision.reason)
		a.ErrorIs(<-dh.settled, errDenied)
		// Supply a fresh synthetic permission on the new channel.
		fresh.next(t, fresh.register(t, testListener(7)), opRegistered)
		a.Equal(1, s2.counts().waiting)
	})
}
