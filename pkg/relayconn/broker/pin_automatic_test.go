//go:build kamune_v3_integration

package broker

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/udppath/udptest"
	"github.com/kamune-org/kamune/pkg/attest"
)

func runningListener(t testing.TB) inviting {
	t.Helper()
	l := invitingListener(t)
	require.New(t).NoError(l.automate())
	return l
}

func (l inviting) offer(t testing.TB, lifetime time.Duration) (*registrationHandle, string) {
	t.Helper()
	a := require.New(t)
	h, err := l.invite(t.Context(), uint64(time.Now().Add(lifetime).Unix()))
	a.NoError(err)
	synctest.Wait()
	state := status(t, l.owner, h)
	a.True(state.lease.After(time.Now()))
	a.False(state.end.complete)
	text, _, err := l.share(h)
	a.NoError(err)
	return h, text
}

func (l inviting) connectDial(t testing.TB, text string) (*pinned, *registrationHandle) {
	t.Helper()
	goal := pinTarget(t, serverAddr, engine.V3Dial)
	d := pinEndpoint(t, testSocket(t, l.n, otherAddr), serverAddr, goal.Role)
	p, h, err := d.redeemOn(t.Context(), pinPort(t), goal, l.service.signer.Identity(), l.local.Key.Identity(), text, true)
	require.New(t).NoError(err)
	t.Cleanup(p.close)
	synctest.Wait()
	return p, h
}

func TestPinnedRunRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListener(t)
		a.ErrorIs(l.automate(), errFlight)
		_, err := l.read(t.Context())
		a.ErrorIs(err, errFlight)
		_, err = l.step(t.Context())
		a.ErrorIs(err, errFlight)
		h, text := l.offer(t, 10*time.Minute)
		second, _ := l.offer(t, 10*time.Minute)
		initial := status(t, l.owner, h)
		time.Sleep(125 * time.Second)
		synctest.Wait()
		<-initial.changed
		now := status(t, l.owner, h)
		a.True(now.lease.After(time.Now()))
		copyOfLink, _, err := l.share(h)
		a.NoError(err)
		a.True(copyOfLink == text)
		a.NoError(l.owner.cancel(second))
		<-second.done
		synctest.Wait()
		ended := status(t, l.owner, second)
		a.True(ended.canceled)
		a.True(ended.end.complete)
		a.Equal(opWithdrawn, ended.end.response)
		a.NoError(ended.end.cause)
		d, dh := l.connectDial(t, text)
		a.Zero(l.service.counts().retries)
		a.True(status(t, l.owner, h).available)
		a.True(status(t, d.owner, dh).available)
		left, err := l.owner.take(t.Context(), h)
		a.NoError(err)
		right, err := d.owner.take(t.Context(), dh)
		a.NoError(err)
		a.Equal(left.response.match, right.response.match)
		a.Equal(left.response.instance, right.response.instance)
		a.True(right.delivery.inviter.present)
		a.Equal(l.local.Key.Identity(), right.delivery.inviter.expected)
		a.Zero(left.delivery.inviter)
		a.Equal(10*time.Second, time.Until(left.until))
		_, err = l.owner.take(t.Context(), h)
		a.ErrorIs(err, errAssociation)
		a.Empty(l.owner.results.waiting)
		a.Empty(d.owner.results.waiting)
		a.Equal(1, l.service.counts().matches)
	})
}

func TestPinnedRunSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListener(t)
		var attempts int
		l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
			if from == clientAddr && b[5] == kindRecord {
				attempts++
			}
			if to == clientAddr && b[5] == kindRecord {
				return 0
			}
			return 1
		})
		h, err := l.invite(t.Context(), uint64(time.Now().Unix()+600))
		a.NoError(err)
		time.Sleep(matchWait - 1)
		synctest.Wait()
		a.EqualValues(1+maxRetries, attempts)
		a.Equal(1, l.service.counts().history)
		select {
		case <-h.done:
			t.Fatal("ended before the deadline")
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		select {
		case err := <-h.settled:
			a.ErrorIs(err, errUncertain)
		default:
			t.Fatal("waiting for traffic to expire a handle")
		}
		a.Empty(l.owner.live)
		time.Sleep(matchWait)
		synctest.Wait()
		a.Empty(l.owner.late)
		a.EqualValues(1+maxRetries, attempts)
		l.n.SetFilter(nil)
		l.offer(t, time.Minute)
	})
}

func TestPinnedRunIndependentPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		pc := &earlyReply{PacketConn: testSocket(t, n, clientAddr)}
		p := pinClient(t, pc, s.local, engine.V3Listen)
		a.NoError(p.automate())
		h, err := p.invite(t.Context(), uint64(time.Now().Unix()+1))
		a.NoError(err)
		synctest.Wait()
		text, _, err := p.share(h)
		a.NoError(err)
		// Block before the earliest renewal of the one-second lease.
		time.Sleep(300 * time.Millisecond)
		synctest.Wait()
		release := make(chan error, 1)
		defer close(release)
		pc.release = release
		var next *registrationHandle
		done := make(chan error, 1)
		go func() {
			var err error
			next, err = p.invite(t.Context(), uint64(time.Now().Unix()+600))
			done <- err
		}()
		synctest.Wait()
		a.Empty(done)
		hidden := p.owner.live[h.create+1].handle
		_, err = p.owner.status(hidden)
		a.ErrorIs(err, errAssociation)
		_, _, err = p.share(hidden)
		a.ErrorIs(err, errAssociation)
		_, err = p.invite(t.Context(), uint64(time.Now().Unix()+600))
		a.ErrorIs(err, errFlight)
		goal := pinTarget(t, s.local, engine.V3Dial)
		d := pinEndpoint(t, testSocket(t, n, otherAddr), s.local, goal.Role)
		dial, _, err := d.redeemOn(t.Context(), pinPort(t), goal, s.signer.Identity(), attest.PublicIdentity{}, text, true)
		a.NoError(err)
		t.Cleanup(dial.close)
		synctest.Wait()
		time.Sleep(800 * time.Millisecond)
		a.Empty(done)
		a.True(status(t, p.owner, h).available)
		match, err := p.owner.take(t.Context(), h)
		a.NoError(err)
		a.Equal(800*time.Millisecond, time.Since(match.delivery.accepted))
		release <- nil
		a.NoError(<-done)
		a.Same(next, hidden)
		_, _, err = p.share(next)
		a.NoError(err)
		synctest.Wait()
		a.Zero(s.counts().retries)
	})
}

func TestPinnedRunEarlyTerminal(t *testing.T) {
	for _, what := range []string{"matched", "refused", "failed match", "failed refusal", "canceled", "retired"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				l := runningListener(t)
				offered, text := l.offer(t, 10*time.Minute)
				refused := what == "refused" || what == "failed refusal"
				if refused {
					a.NoError(l.owner.cancel(offered))
					synctest.Wait()
					a.NoError(<-offered.settled)
				}
				release := make(chan error, 1)
				defer close(release)
				pc := &earlyReply{testSocket(t, l.n, otherAddr), release}
				goal := pinTarget(t, serverAddr, engine.V3Dial)
				d := pinEndpoint(t, pc, serverAddr, goal.Role)
				setup, order, err := pinPort(t).Redeem(t.Context(), goal, l.service.signer.Identity(), attest.PublicIdentity{}, text)
				a.NoError(err)
				defer order.Close()
				p := pinOpen(t, d, setup)
				a.NoError(p.automate())
				o := p.owner
				start := time.Now()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var h *registrationHandle
				result := make(chan error, 1)
				go func() {
					var err error
					h, err = p.consume(ctx, order)
					result <- err
				}()
				synctest.Wait()
				a.Empty(result)
				a.Empty(o.live)
				a.EqualValues(1, o.c.tx.records)
				a.EqualValues(1, o.c.rx.records)
				var hidden *registrationHandle
				if refused {
					a.Empty(o.results.waiting)
				} else {
					a.Len(o.results.waiting, 1)
					for hidden = range o.results.waiting {
					}
					_, err = o.take(t.Context(), hidden)
					a.ErrorIs(err, errAssociation)
					a.ErrorIs(o.cancel(hidden), errAssociation)
					a.Len(o.results.waiting, 1)
				}
				time.Sleep(100 * time.Millisecond)
				var failure error
				switch what {
				case "failed match", "failed refusal":
					failure = io.ErrClosedPipe
				case "canceled":
					cancel()
				case "retired":
					p.grant.Close()
				}
				release <- failure
				err = <-result
				synctest.Wait()
				if what != "matched" && what != "refused" {
					a.Nil(h)
					a.ErrorIs(err, errUncertain)
					if failure != nil {
						a.ErrorIs(err, failure)
					}
					if what == "canceled" {
						a.ErrorIs(err, context.Canceled)
					}
					a.Empty(o.results.waiting)
					if what == "retired" {
						<-p.done
						a.Empty(o.late)
						a.Nil(o.c.keys)
					} else if !refused {
						// A committed remote match still needs an ACK.
						a.EqualValues(2, o.c.tx.records)
						a.Zero(l.service.counts().retries)
						_, err = o.take(t.Context(), hidden)
						a.ErrorIs(err, errAssociation)
					}
					return
				}
				a.NoError(err)
				state := status(t, o, h)
				a.True(state.end.complete)
				if refused {
					a.False(state.available)
					a.Equal(opRefused, state.end.response)
					a.ErrorIs(state.end.cause, errDenied)
					a.EqualValues(1, o.c.tx.records)
					return
				}
				a.True(state.available)
				a.Same(hidden, h)
				m, err := o.take(t.Context(), h)
				a.NoError(err)
				a.Equal(start, m.delivery.accepted)
				a.Equal(9900*time.Millisecond, time.Until(m.until))
				a.Zero(l.service.counts().retries)
			})
		})
	}
}

func TestPinnedRunBlockedExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListener(t)
		h, _ := l.offer(t, time.Second)
		other, _ := l.offer(t, 10*time.Minute)
		o := l.owner
		o.c.mu.Lock()
		lease := o.live[h.create].change.reg
		offer := lease.offer.(*pinOffer)
		count := o.ids
		o.c.mu.Unlock()
		e := l.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		time.Sleep(time.Second)
		synctest.Wait()
		select {
		case err := <-h.settled:
			a.ErrorIs(err, errUncertain)
		default:
			t.Fatal("the writer blocked expiry")
		}
		a.Zero(offer.link)
		a.Nil(lease.offer)
		a.Equal(count, o.ids)
		a.Len(o.live, 1)
		a.NoError(o.cancel(other))
		<-other.done
		synctest.Wait()
		a.Equal(count, o.ids)
		a.Empty(other.settled)
		e.release()
		synctest.Wait()
		a.NoError(<-other.settled)
		a.Equal(count.operation+1, o.ids.operation)
		a.Empty(o.live)
	})
}

func TestPinnedRunBlockedReceipt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListener(t)
		h, text := l.offer(t, 10*time.Minute)
		o := l.owner
		e := l.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		l.connectDial(t, text)
		state := status(t, o, h)
		a.True(state.available)
		peek := func() (*acknowledgment, time.Time) {
			o.c.mu.Lock()
			defer o.c.mu.Unlock()
			a.Len(o.late, 1)
			receipt := o.late[h.create].Value.(*deliveryReceipt)
			return receipt.pending, receipt.end
		}
		first, end := peek()
		a.NotNil(first)
		time.Sleep(400 * time.Millisecond)
		synctest.Wait()
		again, later := peek()
		a.NotNil(again)
		a.NotSame(first, again)
		a.Equal(end, later)
		a.EqualValues(1, o.c.tx.records)
		e.release()
		synctest.Wait()
		ticket, _ := peek()
		a.Nil(ticket)
		a.EqualValues(2, o.c.tx.records)
		a.Zero(l.service.counts().retries)
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		time.Sleep(9600 * time.Millisecond)
		synctest.Wait()
		select {
		case <-state.changed:
		default:
			t.Fatal("no notification for an expired match")
		}
		a.Empty(o.results.waiting)
		_, unchanged := peek()
		a.Equal(end, unchanged)
		time.Sleep(time.Until(end))
		synctest.Wait()
		a.Empty(o.late)
		a.EqualValues(2, o.c.tx.records)
		e.release()
	})
}

// Fail three reservations, including with a deadline error returned
// before any clock has advanced. None may consume a mutation ID.
type pinFault struct {
	net.PacketConn
	faults atomic.Int32
}

func (p *pinFault) SetWriteDeadline(at time.Time) error {
	if p.faults.Load() > 0 {
		p.faults.Add(-1)
		return os.ErrDeadlineExceeded
	}
	return p.PacketConn.SetWriteDeadline(at)
}

func TestPinnedRunReservationBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serve(t, testSocket(t, n, serverAddr))
		pc := &pinFault{PacketConn: testSocket(t, n, clientAddr)}
		p := pinClient(t, pc, s.local, engine.V3Listen)
		a.NoError(p.automate())
		h, err := p.invite(t.Context(), uint64(time.Now().Unix()+600))
		a.NoError(err)
		synctest.Wait()
		pc.faults.Store(3)
		a.NoError(p.owner.cancel(h))
		for i := range 3 {
			synctest.Wait()
			a.EqualValues(2-i, pc.faults.Load())
			p.owner.c.mu.Lock()
			ids := p.owner.ids
			p.owner.c.mu.Unlock()
			a.EqualValues(1, ids.operation)
			a.Empty(h.settled)
			time.Sleep(retryDelay(0, 0))
		}
		synctest.Wait()
		a.NoError(<-h.settled)
		a.EqualValues(2, p.owner.ids.operation)
		a.Zero(s.counts().waiting)
	})
}

func TestPinnedRunRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListener(t)
		h, text := l.offer(t, 10*time.Minute)
		other, _ := l.offer(t, 10*time.Minute)
		e := l.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		l.connectDial(t, text)
		state := status(t, l.owner, h)
		a.True(state.available)
		result := make(chan error, 1)
		go func() {
			_, err := l.invite(t.Context(), uint64(time.Now().Unix()+600))
			result <- err
		}()
		synctest.Wait()
		a.Empty(result)
		l.n.Inject(otherAddr, clientAddr, []byte("independent"))
		l.close()
		a.Error(<-result)
		a.ErrorIs(<-other.settled, errUncertain)
		a.Nil(l.owner.c.keys)
		a.Empty(l.owner.live)
		a.Empty(l.owner.results.waiting)
		a.Empty(l.owner.late)
		a.EqualValues(2, l.owner.c.tx.records)
		<-state.changed
		a.False(status(t, l.owner, h).available)
		e.release()
		pc := e.PacketConn()
		a.NoError(pc.SetReadDeadline(time.Now().Add(time.Second)))
		received(t, pc, otherAddr, []byte("independent"))
		goal := pinTarget(t, serverAddr, l.driver.role)
		goal.Automatic = true
		p := pinOpen(t, l.driver, pinBegin(t, l.local.Brokers, goal, attest.PublicIdentity{}))
		a.NoError(p.automate())
		a.Equal(p.channel.Socket, l.channel.Socket)
		a.NotEqual(p.channel.Attempt, l.channel.Attempt)
		_, err := p.owner.take(t.Context(), h)
		a.ErrorIs(err, errAssociation)
		l.pinned = p
		l.offer(t, 10*time.Minute)
	})
}

// Run the scheduler one reservation at a time. Use two authenticated
// live registrations, plus a full FIFO of already-validated receipts.
// Continuous duplicate delivery cannot monopolize the writer.
func TestPinnedRunRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, _, p := pinListener(t)
		o := p.owner
		for i := range 2 {
			h := p.register(t, testListener(i+1), time.Time{})
			p.next(t, h, opRegistered)
			a.NoError(o.cancel(h))
		}
		notices := make([]operation, handleLimit)
		func() {
			o.c.mu.Lock()
			defer o.c.mu.Unlock()
			for i := range notices {
				reg := testListener(3 + i)
				var err error
				reg.opTuple, err = o.ids.createTuple()
				a.NoError(err)
				op := examples()[7].op
				op.opTuple = reg.opTuple
				op.match.value[2] = byte(i)
				o.remember(association{
					addresses: o.policy, channel: o.c.id, self: clientAddr, register: reg,
				}, time.Now())
				o.receipt(op)
				notices[i] = op
			}
		}()
		runner := &pinRun{p: p}
		tick := func() {
			t.Helper()
			w, err := p.driver.endpoint.reserveBroker(t.Context(), time.Time{})
			a.NoError(err)
			defer w.release()
			packet, _, err := runner.pick(w)
			a.NoError(err)
			a.NotEmpty(packet.wire)
			clear(packet.wire)
		}
		start := o.ids
		for i, op := range notices {
			if i < 2 {
				tick()
				a.Equal(start.operation+uint64(i+1), o.ids.operation)
				a.Equal(opWithdraw, o.live[uint64(i+1)].change.reg.assoc.current.kind)
			}
			tick()
			a.Nil(o.late[op.create].Value.(*deliveryReceipt).pending)
			a.Equal(notices[0].create, o.receipts.Front().Value.(*deliveryReceipt).assoc.register.create)
			o.c.mu.Lock()
			o.receipt(op)
			o.c.mu.Unlock()
		}
		a.Equal(start.operation+2, o.ids.operation)
		a.Equal(start.create, o.ids.create)
		// An ACK cursor pointing to a removed entry must not strand
		// the first receipt added after expiry.
		o.c.mu.Lock()
		o.expire(time.Now().Add(matchWait))
		left := o.receipts.Len()
		reg := testListener(501)
		reg.opTuple = opTuple{501, 1, 601}
		op := examples()[7].op
		op.opTuple = reg.opTuple
		o.remember(association{addresses: o.policy, channel: o.c.id, self: clientAddr, register: reg}, time.Now())
		ticket := o.receipt(op)
		o.c.mu.Unlock()
		a.Zero(left)
		a.Same(ticket, runner.nextAck())
	})
}

// Measure a complete no-work scan with a full set of genuine offers.
// Keep connection, issuance, registration and replies outside the loop.
func BenchmarkPinnedRunInspect(b *testing.B) {
	l := invitingListener(b)
	l.owner.c.mu.Lock()
	l.owner.results = newResults()
	l.owner.c.mu.Unlock()
	for range handleLimit {
		l.create(b, 10*time.Minute)
	}
	runner := &pinRun{p: l.pinned}
	b.ReportAllocs()
	for b.Loop() {
		if runner.inspect(true).IsZero() {
			b.Fatal("channel retired")
		}
	}
}

func TestPinnedRunReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListener(t)
		h, text := l.offer(t, 10*time.Minute)
		other, _ := l.offer(t, 10*time.Minute)
		e := l.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		d, dh := l.connectDial(t, text)
		a.True(status(t, l.owner, h).available)
		a.NoError(l.owner.cancel(other))
		synctest.Wait()
		alt := netip.MustParseAddrPort("198.51.100.2:3001")
		fresh := otherDeployment(t)
		serveAs(t, testSocket(t, l.n, alt), fresh.Broker())
		goal := pinTarget(t, alt, engine.V3Listen)
		b := l.local.Brokers
		q, err := b.Replace(t.Context(), goal, fresh.Identity())
		a.NoError(err)
		setup, err := b.Approve(q, fresh.Identity())
		a.NoError(err)
		a.True(status(t, l.owner, h).available)
		next := pinEndpoint(t, testSocket(t, l.n, netip.MustParseAddrPort("192.0.2.98:4512")), alt, goal.Role)
		current := pinOpen(t, next, setup)
		<-l.done
		e.release()
		a.Nil(l.owner.c.keys)
		a.ErrorIs(<-other.settled, errUncertain)
		a.Empty(l.owner.results.waiting)
		a.EqualValues(2, l.owner.c.tx.records)
		_, err = l.owner.take(t.Context(), h)
		a.ErrorIs(err, errClosed)
		a.NoError(current.automate())
		_, err = current.owner.take(t.Context(), h)
		a.ErrorIs(err, errAssociation)
		_, err = d.owner.take(t.Context(), dh)
		a.NoError(err)
		_, err = current.invite(t.Context(), uint64(time.Now().Unix()+600))
		a.NoError(err)
		synctest.Wait()
		a.Len(current.owner.live, 1)
	})
}
