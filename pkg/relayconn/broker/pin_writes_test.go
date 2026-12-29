//go:build kamune_v3_integration

package broker

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func pinClient(t testing.TB, pc net.PacketConn, server netip.AddrPort, role engine.V3BrokerRole) *pinned {
	t.Helper()
	goal := pinTarget(t, server, role)
	return pinOpen(t, pinEndpoint(t, pc, server, role), pinBegin(t, pinPort(t), goal, testDeployment(t).Identity()))
}

func (p *pinned) synthetic(t testing.TB, op operation, discovery time.Time) intent {
	t.Helper()
	req := ownerPeer{owner: p.owner}.intent(t, op)
	req.discovery = discovery
	req.permit.original = req
	return req
}

func (p *pinned) register(t testing.TB, op operation, discovery time.Time) *registrationHandle {
	t.Helper()
	h, err := p.begin(t.Context(), p.synthetic(t, op, discovery))
	a := require.New(t)
	a.NoError(err)
	a.NotNil(h)
	return h
}

func (p *pinned) next(t testing.TB, h *registrationHandle, kind byte) channelEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ev, err := p.read(ctx)
	a := require.New(t)
	a.NoError(err)
	a.Same(h, ev.handle)
	a.Equal(kind, ev.response.kind)
	return ev
}

func (p *pinned) sendDue(t testing.TB) {
	t.Helper()
	next, err := p.step(t.Context())
	a := require.New(t)
	a.NoError(err)
	a.Zero(next)
}

func TestPinnedOperations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, n, l := pinListener(t)
		end := time.Now().Add(matchWait)
		d := pinClient(t, testSocket(t, n, otherAddr), serverAddr, engine.V3Dial)
		a.NotEqual(l.channel.Socket, d.channel.Socket)
		a.NotEqual(l.channel.Channel, d.channel.Channel)

		first := testListener(1)
		req := l.synthetic(t, first, time.Time{})
		_, _, err := l.owner.begin(req)
		a.ErrorIs(err, errFlight)
		w, err := d.driver.endpoint.reserveBroker(t.Context(), time.Time{})
		a.NoError(err)
		_, _, err = l.owner.beginWrite(w, req)
		w.release()
		a.ErrorIs(err, errFlight)
		_, err = d.begin(t.Context(), req)
		a.ErrorIs(err, errTrust)
		_, err = d.begin(t.Context(), d.synthetic(t, first, end))
		a.ErrorIs(err, errTrust)
		a.Zero(l.owner.c.tx.records)
		a.Zero(d.owner.c.tx.records)
		h, err := l.begin(t.Context(), req)
		a.NoError(err)
		_, err = l.begin(t.Context(), req)
		a.ErrorIs(err, errTrust)
		l.next(t, h, opRegistered)
		another := l.register(t, testListener(2), time.Time{})
		l.next(t, another, opRegistered)
		a.NoError(l.owner.cancel(another))
		l.sendDue(t)
		l.next(t, another, opWithdrawn)
		a.NoError(<-another.settled)
		a.Same(h, l.owner.live[h.create].handle)

		first.role = roleDial
		dial := d.register(t, first, end)
		right := d.next(t, dial, opMatched)
		left := l.next(t, h, opMatched)
		a.Equal(right.response.match, left.response.match)
		a.Equal(clientAddr, right.response.peer)
		a.Equal(otherAddr, left.response.peer)
		a.Equal(end, right.delivery.discovery)
		a.Zero(left.delivery.discovery)
		a.NoError(<-h.settled)
		a.NoError(<-dial.settled)
		a.ErrorIs(l.ack(t.Context(), right.ack), errAssociation)
		a.NoError(l.ack(t.Context(), left.ack))
		a.ErrorIs(l.ack(t.Context(), left.ack), errAssociation)
		a.NoError(d.ack(t.Context(), right.ack))
		_, err = d.begin(t.Context(), d.synthetic(t, first, end))
		a.ErrorIs(err, errLimit)
		a.Empty(l.owner.live)
		a.Empty(d.owner.live)
	})
}

func TestPinnedMatchLoopback(t *testing.T) {
	a := require.New(t)
	s := serve(t, loopback(t))
	l := pinClient(t, loopback(t), s.local, engine.V3Listen)
	end := time.Now().Add(matchWait)
	d := pinClient(t, loopback(t), s.local, engine.V3Dial)
	op := testListener(1)
	l.next(t, l.register(t, op, time.Time{}), opRegistered)
	op.role = roleDial
	d.register(t, op, end)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for _, p := range []*pinned{l, d} {
		ev, err := p.read(ctx)
		a.ErrorIs(err, errDestination)
		a.Zero(ev)
	}
}

func TestPinnedRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, n, p := pinListener(t)
		var lost []byte
		n.SetFilter(func(_, to netip.AddrPort, b []byte) int {
			if to == clientAddr && lost == nil {
				lost = bytes.Clone(b)
				return 0
			}
			return 1
		})
		start := time.Now()
		h := p.register(t, testListener(1), time.Time{})
		synctest.Wait()
		a.NotEmpty(lost)
		next, err := p.step(t.Context())
		a.NoError(err)
		a.True(next.After(start))
		time.Sleep(time.Until(next))
		p.sendDue(t)
		got := p.next(t, h, opRegistered)
		a.EqualValues(1, got.response.number)
		r := p.owner.live[h.create].change.reg
		a.Equal(start.Add(time.Duration(got.response.lease)*time.Second), r.lease)
		n.Inject(serverAddr, clientAddr, lost)
		ev, err := p.read(t.Context())
		a.ErrorIs(err, errAssociation)
		a.Zero(ev)
		for time.Since(start) < 125*time.Second {
			a.True(r.renew.After(time.Now()))
			time.Sleep(time.Until(r.renew))
			p.sendDue(t)
			p.next(t, h, opRegistered)
		}
		_, err = p.serviceID()
		a.NoError(err)
		a.NoError(p.owner.cancel(h))
		p.sendDue(t)
		p.next(t, h, opWithdrawn)
		a.NoError(<-h.settled)
		time.Sleep(120 * time.Second)
		<-p.done
		a.Nil(p.owner.c.keys)
	})
}

func TestPinnedQueuedWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, _, p := pinListener(t)
		e := p.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		start := time.Now()
		req := p.synthetic(t, testListener(1), time.Time{})
		_, err := p.begin(t.Context(), req)
		a.ErrorIs(err, os.ErrDeadlineExceeded)
		a.Equal(time.Second, time.Since(start))
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() { _, err := p.begin(ctx, req); result <- err }()
		synctest.Wait()
		_, err = p.step(t.Context())
		a.ErrorIs(err, errFlight)
		cancel()
		a.ErrorIs(<-result, context.Canceled)
		a.Zero(p.owner.c.tx.records)
		a.Zero(p.owner.ids)
		e.release()
		h, err := p.begin(t.Context(), req)
		a.NoError(err)
		synctest.Wait()
		time.Sleep(time.Until(p.owner.live[h.create].change.retryAt))
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		go func() { _, err := p.step(t.Context()); result <- err }()
		synctest.Wait()
		a.ErrorIs(p.owner.cancel(h), errUncertain)
		e.release()
		a.NoError(<-result)
		a.ErrorIs(<-h.settled, errUncertain)
		a.EqualValues(1, p.owner.c.tx.records)
		ev, err := p.read(t.Context())
		a.ErrorIs(err, errAssociation)
		a.Zero(ev)
	})
}

// Pause the first record after delivery and before the caller knows
// its outcome. A broker may answer even a locally failed send.
type earlyReply struct {
	net.PacketConn
	release chan error
}

func (pc *earlyReply) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := pc.PacketConn.WriteTo(b, addr)
	if err == nil && len(b) > 5 && b[5] == kindRecord && pc.release != nil {
		err = <-pc.release
		pc.release = nil
		if err != nil {
			return 0, err
		}
	}
	return n, err
}

func TestPinnedEarlyReply(t *testing.T) {
	for _, what := range []string{"success", "socket error", "caller cancelled", "grant retired"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				n := udptest.New()
				serve(t, testSocket(t, n, serverAddr))
				release := make(chan error, 1)
				defer close(release)
				pc := &earlyReply{testSocket(t, n, clientAddr), release}
				p := pinClient(t, pc, serverAddr, engine.V3Listen)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req := p.synthetic(t, testListener(1), time.Time{})
				sent, received := make(chan error, 1), make(chan error, 1)
				var h *registrationHandle
				var ev channelEvent
				go func() {
					var err error
					ev, err = p.read(t.Context())
					received <- err
				}()
				go func() {
					var err error
					h, err = p.begin(ctx, req)
					sent <- err
				}()
				synctest.Wait()
				a.Empty(sent)
				a.Empty(received)
				a.EqualValues(1, p.owner.c.tx.records)
				a.Zero(p.owner.c.rx.records)
				var fault error
				switch what {
				case "socket error":
					fault = io.ErrClosedPipe
				case "caller cancelled":
					cancel()
				case "grant retired":
					p.grant.Close()
				}
				release <- fault
				err := <-sent
				readErr := <-received
				if what == "success" {
					a.NoError(err)
					a.NoError(readErr)
					a.NotNil(h)
					a.Same(h, ev.handle)
					a.Equal(opRegistered, ev.response.kind)
					return
				}
				a.ErrorIs(err, errUncertain)
				a.Nil(h)
				a.Error(readErr)
				a.Zero(ev)
				a.Empty(p.owner.live)
				if what == "grant retired" {
					<-p.done
					a.Nil(p.owner.c.keys)
					return
				}
				if fault != nil {
					a.ErrorIs(err, fault)
				} else {
					a.ErrorIs(err, context.Canceled)
				}
				a.ErrorIs(readErr, errAssociation)
				time.Sleep(time.Second)
				_, err = p.step(t.Context())
				a.NoError(err)
				a.EqualValues(1, p.owner.c.tx.records)
				p.next(t, p.register(t, testListener(2), time.Time{}), opRegistered)
			})
		})
	}
}

func TestPinnedReplacementWhileQueued(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b, n, old := pinListener(t)
		e := old.driver.endpoint
		h := old.register(t, testListener(1), time.Time{})
		old.next(t, h, opRegistered)
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		req := old.synthetic(t, testListener(2), time.Time{})
		result := make(chan error, 1)
		go func() { _, err := old.begin(t.Context(), req); result <- err }()
		synctest.Wait()
		fresh := otherDeployment(t)
		alt := netip.MustParseAddrPort("198.51.100.2:3001")
		serveAs(t, testSocket(t, n, alt), fresh.Broker())
		goal := pinTarget(t, alt, engine.V3Listen)
		next := pinEndpoint(t, testSocket(t, n, otherAddr), alt, goal.Role)
		q, err := b.Replace(t.Context(), goal, fresh.Identity())
		a.NoError(err)
		setup, err := b.Approve(q, fresh.Identity())
		a.NoError(err)
		a.Empty(result)
		current := pinOpen(t, next, setup)
		a.ErrorIs(<-result, context.Canceled)
		<-old.done
		a.Nil(old.owner.c.keys)
		a.ErrorIs(<-h.settled, errUncertain)
		a.EqualValues(1, old.owner.c.tx.records)
		e.release()
		_, err = old.begin(t.Context(), req)
		a.ErrorIs(err, errClosed)
		_, err = current.begin(t.Context(), req)
		a.ErrorIs(err, errTrust)
		current.next(t, current.register(t, testListener(2), time.Time{}), opRegistered)
	})
}

func TestPinnedLateMatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, n, l := pinListener(t)
		end := time.Now().Add(matchWait)
		d := pinClient(t, testSocket(t, n, otherAddr), serverAddr, engine.V3Dial)
		op := testListener(1)
		h := l.register(t, op, time.Time{})
		l.next(t, h, opRegistered)
		op.role = roleDial
		d.next(t, d.register(t, op, end), opMatched)
		synctest.Wait()
		a.NoError(l.owner.cancel(h))
		ev, err := l.read(t.Context())
		a.NoError(err)
		a.NotNil(ev.ack)
		a.Nil(ev.handle)
		a.Zero(ev.response)
		a.Zero(ev.delivery)
		a.ErrorIs(<-h.settled, errUncertain)
		e := l.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		acked := make(chan error, 1)
		go func() { acked <- l.ack(t.Context(), ev.ack) }()
		synctest.Wait()
		l.close()
		a.ErrorIs(<-acked, context.Canceled)
		a.EqualValues(1, l.owner.c.tx.records)
		e.release()
	})
}

func TestPinnedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		serve(t, testSocket(t, n, serverAddr))
		start := time.Now()
		d := pinClient(t, testSocket(t, n, clientAddr), serverAddr, engine.V3Dial)
		e := d.driver.endpoint
		op := testListener(1)
		op.role = roleDial
		end := start.Add(40 * time.Millisecond)
		req := d.synthetic(t, op, end)
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		_, err := d.begin(t.Context(), req)
		a.ErrorIs(err, os.ErrDeadlineExceeded)
		a.Equal(end, time.Now())
		e.release()
		_, err = d.begin(t.Context(), req)
		a.ErrorIs(err, os.ErrDeadlineExceeded)
		a.Zero(d.owner.c.tx.records)
		a.Zero(d.owner.ids)
	})
}

func TestPinnedLastRecordAndAge(t *testing.T) {
	for _, what := range []string{"records", "age"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				limits := testLimits()
				if what == "records" {
					limits.records = 1
				} else {
					limits.age = 10
				}
				n := udptest.New()
				serveLimits(t, testSocket(t, n, serverAddr), testDeployment(t).Broker(), limits)
				p := pinClient(t, testSocket(t, n, clientAddr), serverAddr, engine.V3Listen)
				c := p.owner.c
				start := time.Now()
				time.Sleep(time.Second)
				h, err := p.begin(t.Context(), p.synthetic(t, testListener(1), time.Time{}))
				if what == "records" {
					a.ErrorIs(err, errClosed)
					a.Nil(h)
					<-p.done
					a.Equal(start, c.active)
					a.EqualValues(1, c.tx.records)
				} else {
					a.NoError(err)
					p.next(t, h, opRegistered)
					time.Sleep(9 * time.Second)
					<-p.done
					a.Equal(10*time.Second, time.Since(start))
					a.ErrorIs(<-h.settled, errUncertain)
				}
				a.Empty(p.owner.live)
				a.Nil(c.keys)
			})
		})
	}
}

// Cancel at the post-seal authority check, before the writer can
// commit. This uses the original grant for every actual decision.
type suppress struct {
	clientAuthority
	cancel context.CancelFunc
}

func (a suppress) decide(o *clientOwner) (time.Time, error) {
	at, err := a.clientAuthority.decide(o)
	if o.c.tx.records != 0 {
		a.cancel()
	}
	return at, err
}

func TestPinnedSuppressedSeal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, _, p := pinListener(t)
		c := p.owner.c
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c.mu.Lock()
		original := c.binding.authority
		c.binding.authority = suppress{original, cancel}
		start := c.active
		c.mu.Unlock()
		time.Sleep(time.Second)
		req := p.synthetic(t, testListener(1), time.Time{})
		h, err := p.begin(ctx, req)
		a.ErrorIs(err, context.Canceled)
		a.NotErrorIs(err, errUncertain)
		a.Nil(h)
		c.mu.Lock()
		c.binding.authority = original
		c.mu.Unlock()
		a.EqualValues(1, c.tx.records)
		a.Equal(start, c.active)
		a.Empty(p.owner.live)
		_, err = p.begin(t.Context(), req)
		a.ErrorIs(err, errTrust)
		h = p.register(t, testListener(2), time.Time{})
		p.next(t, h, opRegistered)
		a.EqualValues(2, h.create)
		a.EqualValues(2, c.tx.records)
	})
}

// Include writer reservation, active pin checks and scanning the full
// listener set. Do not charge setup or the initial 256 registrations.
func BenchmarkPinnedSweep(b *testing.B) {
	_, _, p := pinListener(b)
	for i := range handleLimit {
		h := p.register(b, testListener(i+1), time.Time{})
		p.next(b, h, opRegistered)
	}
	b.ReportAllocs()
	for b.Loop() {
		next, err := p.step(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		if next.IsZero() {
			b.StopTimer()
			ctx, cancel := context.WithTimeout(b.Context(), 3*time.Second)
			ev, err := p.read(ctx)
			cancel()
			if err != nil || ev.response.kind != opRegistered {
				b.Fatal("renewal failed")
			}
			b.StartTimer()
		}
	}
	require.New(b).Len(p.owner.live, handleLimit)
}
