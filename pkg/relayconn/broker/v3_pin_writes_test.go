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

func pinClientV3(t testing.TB, pc net.PacketConn, server netip.AddrPort, role engine.V3TestBrokerRole) *pinnedV3 {
	t.Helper()
	goal := pinTargetV3(t, server, role)
	return pinOpenV3(t, pinEndpointV3(t, pc, server, role), pinBeginV3(t, pinPortV3(t), goal, deploymentV3(t).Identity()))
}

func (p *pinnedV3) synthetic(t testing.TB, op v3Operation, discovery time.Time) v3Intent {
	t.Helper()
	req := ownerPeerV3{owner: p.owner}.intent(t, op)
	req.discovery = discovery
	req.permit.original = req
	return req
}

func (p *pinnedV3) register(t testing.TB, op v3Operation, discovery time.Time) *v3Handle {
	t.Helper()
	h, err := p.begin(t.Context(), p.synthetic(t, op, discovery))
	a := require.New(t)
	a.NoError(err)
	a.NotNil(h)
	return h
}

func (p *pinnedV3) next(t testing.TB, h *v3Handle, kind byte) v3Event {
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

func (p *pinnedV3) sendDue(t testing.TB) {
	t.Helper()
	next, err := p.step(t.Context())
	a := require.New(t)
	a.NoError(err)
	a.Zero(next)
}

func TestV3PinnedOperations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, n, l := pinListenerV3(t)
		end := time.Now().Add(v3MatchWait)
		d := pinClientV3(t, socketV3(t, n, otherAddrV3), serverAddrV3, engine.V3TestDial)
		a.NotEqual(l.channel.Socket, d.channel.Socket)
		a.NotEqual(l.channel.Channel, d.channel.Channel)

		first := listenerV3(1)
		req := l.synthetic(t, first, time.Time{})
		_, _, err := l.owner.begin(req)
		a.ErrorIs(err, errV3Flight)
		w, err := d.driver.endpoint.reserveBroker(t.Context(), time.Time{})
		a.NoError(err)
		_, _, err = l.owner.beginWrite(w, req)
		w.release()
		a.ErrorIs(err, errV3Flight)
		_, err = d.begin(t.Context(), req)
		a.ErrorIs(err, errV3Trust)
		_, err = d.begin(t.Context(), d.synthetic(t, first, end))
		a.ErrorIs(err, errV3Trust)
		a.Zero(l.owner.c.tx.records)
		a.Zero(d.owner.c.tx.records)
		h, err := l.begin(t.Context(), req)
		a.NoError(err)
		_, err = l.begin(t.Context(), req)
		a.ErrorIs(err, errV3Trust)
		l.next(t, h, v3Registered)
		another := l.register(t, listenerV3(2), time.Time{})
		l.next(t, another, v3Registered)
		a.NoError(l.owner.cancel(another))
		l.sendDue(t)
		l.next(t, another, v3Withdrawn)
		a.NoError(<-another.settled)
		a.Same(h, l.owner.live[h.create].handle)

		first.role = v3Dial
		dial := d.register(t, first, end)
		right := d.next(t, dial, v3Matched)
		left := l.next(t, h, v3Matched)
		a.Equal(right.response.match, left.response.match)
		a.Equal(clientAddrV3, right.response.peer)
		a.Equal(otherAddrV3, left.response.peer)
		a.Equal(end, right.delivery.discovery)
		a.Zero(left.delivery.discovery)
		a.NoError(<-h.settled)
		a.NoError(<-dial.settled)
		a.ErrorIs(l.ack(t.Context(), right.ack), errV3Association)
		a.NoError(l.ack(t.Context(), left.ack))
		a.ErrorIs(l.ack(t.Context(), left.ack), errV3Association)
		a.NoError(d.ack(t.Context(), right.ack))
		_, err = d.begin(t.Context(), d.synthetic(t, first, end))
		a.ErrorIs(err, errV3Limit)
		a.Empty(l.owner.live)
		a.Empty(d.owner.live)
	})
}

func TestV3PinnedMatchLoopback(t *testing.T) {
	a := require.New(t)
	s := serveV3(t, loopbackV3(t))
	l := pinClientV3(t, loopbackV3(t), s.local, engine.V3TestListen)
	end := time.Now().Add(v3MatchWait)
	d := pinClientV3(t, loopbackV3(t), s.local, engine.V3TestDial)
	op := listenerV3(1)
	l.next(t, l.register(t, op, time.Time{}), v3Registered)
	op.role = v3Dial
	d.register(t, op, end)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for _, p := range []*pinnedV3{l, d} {
		ev, err := p.read(ctx)
		a.ErrorIs(err, errV3Destination)
		a.Zero(ev)
	}
}

func TestV3PinnedRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, n, p := pinListenerV3(t)
		var lost []byte
		n.SetFilter(func(_, to netip.AddrPort, b []byte) int {
			if to == clientAddrV3 && lost == nil {
				lost = bytes.Clone(b)
				return 0
			}
			return 1
		})
		start := time.Now()
		h := p.register(t, listenerV3(1), time.Time{})
		synctest.Wait()
		a.NotEmpty(lost)
		next, err := p.step(t.Context())
		a.NoError(err)
		a.True(next.After(start))
		time.Sleep(time.Until(next))
		p.sendDue(t)
		got := p.next(t, h, v3Registered)
		a.EqualValues(1, got.response.number)
		r := p.owner.live[h.create].change.reg
		a.Equal(start.Add(time.Duration(got.response.lease)*time.Second), r.lease)
		n.Inject(serverAddrV3, clientAddrV3, lost)
		ev, err := p.read(t.Context())
		a.ErrorIs(err, errV3Association)
		a.Zero(ev)
		for time.Since(start) < 125*time.Second {
			a.True(r.renew.After(time.Now()))
			time.Sleep(time.Until(r.renew))
			p.sendDue(t)
			p.next(t, h, v3Registered)
		}
		_, err = p.serviceID()
		a.NoError(err)
		a.NoError(p.owner.cancel(h))
		p.sendDue(t)
		p.next(t, h, v3Withdrawn)
		a.NoError(<-h.settled)
		time.Sleep(120 * time.Second)
		<-p.done
		a.Nil(p.owner.c.keys)
	})
}

func TestV3PinnedQueuedWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, _, p := pinListenerV3(t)
		e := p.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		start := time.Now()
		req := p.synthetic(t, listenerV3(1), time.Time{})
		_, err := p.begin(t.Context(), req)
		a.ErrorIs(err, os.ErrDeadlineExceeded)
		a.Equal(time.Second, time.Since(start))
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() { _, err := p.begin(ctx, req); result <- err }()
		synctest.Wait()
		_, err = p.step(t.Context())
		a.ErrorIs(err, errV3Flight)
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
		a.ErrorIs(p.owner.cancel(h), errV3Uncertain)
		e.release()
		a.NoError(<-result)
		a.ErrorIs(<-h.settled, errV3Uncertain)
		a.EqualValues(1, p.owner.c.tx.records)
		ev, err := p.read(t.Context())
		a.ErrorIs(err, errV3Association)
		a.Zero(ev)
	})
}

// Pause the first record after delivery and before the caller knows
// its outcome. A broker may answer even a locally failed send.
type earlyReplyV3 struct {
	net.PacketConn
	release chan error
}

func (pc *earlyReplyV3) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := pc.PacketConn.WriteTo(b, addr)
	if err == nil && len(b) > 5 && b[5] == v3Record && pc.release != nil {
		err = <-pc.release
		pc.release = nil
		if err != nil {
			return 0, err
		}
	}
	return n, err
}

func TestV3PinnedEarlyReply(t *testing.T) {
	for _, what := range []string{"success", "socket error", "caller cancelled", "grant retired"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				n := udptest.New()
				serveV3(t, socketV3(t, n, serverAddrV3))
				release := make(chan error, 1)
				defer close(release)
				pc := &earlyReplyV3{socketV3(t, n, clientAddrV3), release}
				p := pinClientV3(t, pc, serverAddrV3, engine.V3TestListen)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req := p.synthetic(t, listenerV3(1), time.Time{})
				sent, received := make(chan error, 1), make(chan error, 1)
				var h *v3Handle
				var ev v3Event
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
					a.Equal(v3Registered, ev.response.kind)
					return
				}
				a.ErrorIs(err, errV3Uncertain)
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
				a.ErrorIs(readErr, errV3Association)
				time.Sleep(time.Second)
				_, err = p.step(t.Context())
				a.NoError(err)
				a.EqualValues(1, p.owner.c.tx.records)
				p.next(t, p.register(t, listenerV3(2), time.Time{}), v3Registered)
			})
		})
	}
}

func TestV3PinnedReplacementWhileQueued(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b, n, old := pinListenerV3(t)
		e := old.driver.endpoint
		h := old.register(t, listenerV3(1), time.Time{})
		old.next(t, h, v3Registered)
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		req := old.synthetic(t, listenerV3(2), time.Time{})
		result := make(chan error, 1)
		go func() { _, err := old.begin(t.Context(), req); result <- err }()
		synctest.Wait()
		fresh := otherDeploymentV3(t)
		alt := netip.MustParseAddrPort("198.51.100.2:3001")
		serveAsV3(t, socketV3(t, n, alt), fresh.Broker())
		goal := pinTargetV3(t, alt, engine.V3TestListen)
		next := pinEndpointV3(t, socketV3(t, n, otherAddrV3), alt, goal.Role)
		q, err := b.Replace(t.Context(), goal, fresh.Identity())
		a.NoError(err)
		setup, err := b.Approve(q, fresh.Identity())
		a.NoError(err)
		a.Empty(result)
		current := pinOpenV3(t, next, setup)
		a.ErrorIs(<-result, context.Canceled)
		<-old.done
		a.Nil(old.owner.c.keys)
		a.ErrorIs(<-h.settled, errV3Uncertain)
		a.EqualValues(1, old.owner.c.tx.records)
		e.release()
		_, err = old.begin(t.Context(), req)
		a.ErrorIs(err, errV3Closed)
		_, err = current.begin(t.Context(), req)
		a.ErrorIs(err, errV3Trust)
		current.next(t, current.register(t, listenerV3(2), time.Time{}), v3Registered)
	})
}

func TestV3PinnedLateMatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, n, l := pinListenerV3(t)
		end := time.Now().Add(v3MatchWait)
		d := pinClientV3(t, socketV3(t, n, otherAddrV3), serverAddrV3, engine.V3TestDial)
		op := listenerV3(1)
		h := l.register(t, op, time.Time{})
		l.next(t, h, v3Registered)
		op.role = v3Dial
		d.next(t, d.register(t, op, end), v3Matched)
		synctest.Wait()
		a.NoError(l.owner.cancel(h))
		ev, err := l.read(t.Context())
		a.NoError(err)
		a.NotNil(ev.ack)
		a.Nil(ev.handle)
		a.Zero(ev.response)
		a.Zero(ev.delivery)
		a.ErrorIs(<-h.settled, errV3Uncertain)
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

func TestV3PinnedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		serveV3(t, socketV3(t, n, serverAddrV3))
		start := time.Now()
		d := pinClientV3(t, socketV3(t, n, clientAddrV3), serverAddrV3, engine.V3TestDial)
		e := d.driver.endpoint
		op := listenerV3(1)
		op.role = v3Dial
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

func TestV3PinnedLastRecordAndAge(t *testing.T) {
	for _, what := range []string{"records", "age"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				limits := capsV3()
				if what == "records" {
					limits.records = 1
				} else {
					limits.age = 10
				}
				n := udptest.New()
				serveLimitsV3(t, socketV3(t, n, serverAddrV3), deploymentV3(t).Broker(), limits)
				p := pinClientV3(t, socketV3(t, n, clientAddrV3), serverAddrV3, engine.V3TestListen)
				c := p.owner.c
				start := time.Now()
				time.Sleep(time.Second)
				h, err := p.begin(t.Context(), p.synthetic(t, listenerV3(1), time.Time{}))
				if what == "records" {
					a.ErrorIs(err, errV3Closed)
					a.Nil(h)
					<-p.done
					a.Equal(start, c.active)
					a.EqualValues(1, c.tx.records)
				} else {
					a.NoError(err)
					p.next(t, h, v3Registered)
					time.Sleep(9 * time.Second)
					<-p.done
					a.Equal(10*time.Second, time.Since(start))
					a.ErrorIs(<-h.settled, errV3Uncertain)
				}
				a.Empty(p.owner.live)
				a.Nil(c.keys)
			})
		})
	}
}

// Cancel at the post-seal authority check, before the writer can
// commit. This uses the original grant for every actual decision.
type suppressV3 struct {
	v3ClientAuthority
	cancel context.CancelFunc
}

func (a suppressV3) decide(o *v3ClientOwner) (time.Time, error) {
	at, err := a.v3ClientAuthority.decide(o)
	if o.c.tx.records != 0 {
		a.cancel()
	}
	return at, err
}

func TestV3PinnedSuppressedSeal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, _, p := pinListenerV3(t)
		c := p.owner.c
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c.mu.Lock()
		original := c.binding.authority
		c.binding.authority = suppressV3{original, cancel}
		start := c.active
		c.mu.Unlock()
		time.Sleep(time.Second)
		req := p.synthetic(t, listenerV3(1), time.Time{})
		h, err := p.begin(ctx, req)
		a.ErrorIs(err, context.Canceled)
		a.NotErrorIs(err, errV3Uncertain)
		a.Nil(h)
		c.mu.Lock()
		c.binding.authority = original
		c.mu.Unlock()
		a.EqualValues(1, c.tx.records)
		a.Equal(start, c.active)
		a.Empty(p.owner.live)
		_, err = p.begin(t.Context(), req)
		a.ErrorIs(err, errV3Trust)
		h = p.register(t, listenerV3(2), time.Time{})
		p.next(t, h, v3Registered)
		a.EqualValues(2, h.create)
		a.EqualValues(2, c.tx.records)
	})
}

// Include writer reservation, active pin checks and scanning the full
// listener set. Do not charge setup or the initial 256 registrations.
func BenchmarkV3PinnedSweep(b *testing.B) {
	_, _, p := pinListenerV3(b)
	for i := range v3HandleLimit {
		h := p.register(b, listenerV3(i+1), time.Time{})
		p.next(b, h, v3Registered)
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
			if err != nil || ev.response.kind != v3Registered {
				b.Fatal("renewal failed")
			}
			b.StartTimer()
		}
	}
	require.New(b).Len(p.owner.live, v3HandleLimit)
}
