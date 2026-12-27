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

func runningListenerV3(t testing.TB) invitingV3 {
	t.Helper()
	l := invitingListenerV3(t)
	require.New(t).NoError(l.automate())
	return l
}

func (l invitingV3) offer(t testing.TB, lifetime time.Duration) (*v3Handle, string) {
	t.Helper()
	a := require.New(t)
	h, err := l.invite(t.Context(), uint64(time.Now().Add(lifetime).Unix()))
	a.NoError(err)
	synctest.Wait()
	state := statusV3(t, l.owner, h)
	a.True(state.lease.After(time.Now()))
	a.False(state.end.complete)
	text, _, err := l.share(h)
	a.NoError(err)
	return h, text
}

func (l invitingV3) connectDial(t testing.TB, text string) (*pinnedV3, *v3Handle) {
	t.Helper()
	goal := pinTargetV3(t, serverAddrV3, engine.V3TestDial)
	d := pinEndpointV3(t, socketV3(t, l.n, otherAddrV3), serverAddrV3, goal.Role)
	p, h, err := d.redeemOn(t.Context(), pinPortV3(t), goal, l.service.signer.Identity(), l.local.Key.Identity(), text, true)
	require.New(t).NoError(err)
	t.Cleanup(p.close)
	synctest.Wait()
	return p, h
}

func TestV3PinnedRunRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		a.ErrorIs(l.automate(), errV3Flight)
		_, err := l.read(t.Context())
		a.ErrorIs(err, errV3Flight)
		_, err = l.step(t.Context())
		a.ErrorIs(err, errV3Flight)
		h, text := l.offer(t, 10*time.Minute)
		second, _ := l.offer(t, 10*time.Minute)
		initial := statusV3(t, l.owner, h)
		time.Sleep(125 * time.Second)
		synctest.Wait()
		<-initial.changed
		now := statusV3(t, l.owner, h)
		a.True(now.lease.After(time.Now()))
		copyOfLink, _, err := l.share(h)
		a.NoError(err)
		a.True(copyOfLink == text)
		a.NoError(l.owner.cancel(second))
		<-second.done
		synctest.Wait()
		ended := statusV3(t, l.owner, second)
		a.True(ended.canceled)
		a.True(ended.end.complete)
		a.Equal(v3Withdrawn, ended.end.response)
		a.NoError(ended.end.cause)
		d, dh := l.connectDial(t, text)
		a.Zero(l.service.counts().retries)
		a.True(statusV3(t, l.owner, h).available)
		a.True(statusV3(t, d.owner, dh).available)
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
		a.ErrorIs(err, errV3Association)
		a.Empty(l.owner.results.waiting)
		a.Empty(d.owner.results.waiting)
		a.Equal(1, l.service.counts().matches)
	})
}

func TestV3PinnedRunSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		var attempts int
		l.n.SetFilter(func(from, to netip.AddrPort, b []byte) int {
			if from == clientAddrV3 && b[5] == v3Record {
				attempts++
			}
			if to == clientAddrV3 && b[5] == v3Record {
				return 0
			}
			return 1
		})
		h, err := l.invite(t.Context(), uint64(time.Now().Unix()+600))
		a.NoError(err)
		time.Sleep(v3MatchWait - 1)
		synctest.Wait()
		a.EqualValues(1+v3MaxRetries, attempts)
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
			a.ErrorIs(err, errV3Uncertain)
		default:
			t.Fatal("waiting for traffic to expire a handle")
		}
		a.Empty(l.owner.live)
		time.Sleep(v3MatchWait)
		synctest.Wait()
		a.Empty(l.owner.late)
		a.EqualValues(1+v3MaxRetries, attempts)
		l.n.SetFilter(nil)
		l.offer(t, time.Minute)
	})
}

func TestV3PinnedRunIndependentPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		pc := &earlyReplyV3{PacketConn: socketV3(t, n, clientAddrV3)}
		p := pinClientV3(t, pc, s.local, engine.V3TestListen)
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
		var next *v3Handle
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
		a.ErrorIs(err, errV3Association)
		_, _, err = p.share(hidden)
		a.ErrorIs(err, errV3Association)
		_, err = p.invite(t.Context(), uint64(time.Now().Unix()+600))
		a.ErrorIs(err, errV3Flight)
		goal := pinTargetV3(t, s.local, engine.V3TestDial)
		d := pinEndpointV3(t, socketV3(t, n, otherAddrV3), s.local, goal.Role)
		dial, _, err := d.redeemOn(t.Context(), pinPortV3(t), goal, s.signer.Identity(), attest.PublicIdentity{}, text, true)
		a.NoError(err)
		t.Cleanup(dial.close)
		synctest.Wait()
		time.Sleep(800 * time.Millisecond)
		a.Empty(done)
		a.True(statusV3(t, p.owner, h).available)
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

func TestV3PinnedRunEarlyTerminal(t *testing.T) {
	for _, what := range []string{"matched", "refused", "failed match", "failed refusal", "canceled", "retired"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				l := runningListenerV3(t)
				offered, text := l.offer(t, 10*time.Minute)
				refused := what == "refused" || what == "failed refusal"
				if refused {
					a.NoError(l.owner.cancel(offered))
					synctest.Wait()
					a.NoError(<-offered.settled)
				}
				release := make(chan error, 1)
				defer close(release)
				pc := &earlyReplyV3{socketV3(t, l.n, otherAddrV3), release}
				goal := pinTargetV3(t, serverAddrV3, engine.V3TestDial)
				d := pinEndpointV3(t, pc, serverAddrV3, goal.Role)
				setup, order, err := pinPortV3(t).Redeem(t.Context(), goal, l.service.signer.Identity(), attest.PublicIdentity{}, text)
				a.NoError(err)
				defer order.Close()
				p := pinOpenV3(t, d, setup)
				a.NoError(p.automate())
				o := p.owner
				start := time.Now()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var h *v3Handle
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
				var hidden *v3Handle
				if refused {
					a.Empty(o.results.waiting)
				} else {
					a.Len(o.results.waiting, 1)
					for hidden = range o.results.waiting {
					}
					_, err = o.take(t.Context(), hidden)
					a.ErrorIs(err, errV3Association)
					a.ErrorIs(o.cancel(hidden), errV3Association)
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
					a.ErrorIs(err, errV3Uncertain)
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
						a.ErrorIs(err, errV3Association)
					}
					return
				}
				a.NoError(err)
				state := statusV3(t, o, h)
				a.True(state.end.complete)
				if refused {
					a.False(state.available)
					a.Equal(v3Refused, state.end.response)
					a.ErrorIs(state.end.cause, errV3Denied)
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

func TestV3PinnedRunBlockedExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		h, _ := l.offer(t, time.Second)
		other, _ := l.offer(t, 10*time.Minute)
		o := l.owner
		o.c.mu.Lock()
		lease := o.live[h.create].change.reg
		offer := lease.offer.(*pinOfferV3)
		count := o.ids
		o.c.mu.Unlock()
		e := l.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		time.Sleep(time.Second)
		synctest.Wait()
		select {
		case err := <-h.settled:
			a.ErrorIs(err, errV3Uncertain)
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

func TestV3PinnedRunBlockedReceipt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		h, text := l.offer(t, 10*time.Minute)
		o := l.owner
		e := l.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		l.connectDial(t, text)
		state := statusV3(t, o, h)
		a.True(state.available)
		peek := func() (*v3Acknowledgment, time.Time) {
			o.c.mu.Lock()
			defer o.c.mu.Unlock()
			a.Len(o.late, 1)
			receipt := o.late[h.create].Value.(*v3Receipt)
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
type pinFaultV3 struct {
	net.PacketConn
	faults atomic.Int32
}

func (p *pinFaultV3) SetWriteDeadline(at time.Time) error {
	if p.faults.Load() > 0 {
		p.faults.Add(-1)
		return os.ErrDeadlineExceeded
	}
	return p.PacketConn.SetWriteDeadline(at)
}

func TestV3PinnedRunReservationBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		s := serveV3(t, socketV3(t, n, serverAddrV3))
		pc := &pinFaultV3{PacketConn: socketV3(t, n, clientAddrV3)}
		p := pinClientV3(t, pc, s.local, engine.V3TestListen)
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
			time.Sleep(retryDelayV3(0, 0))
		}
		synctest.Wait()
		a.NoError(<-h.settled)
		a.EqualValues(2, p.owner.ids.operation)
		a.Zero(s.counts().waiting)
	})
}

func TestV3PinnedRunRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		h, text := l.offer(t, 10*time.Minute)
		other, _ := l.offer(t, 10*time.Minute)
		e := l.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		l.connectDial(t, text)
		state := statusV3(t, l.owner, h)
		a.True(state.available)
		result := make(chan error, 1)
		go func() {
			_, err := l.invite(t.Context(), uint64(time.Now().Unix()+600))
			result <- err
		}()
		synctest.Wait()
		a.Empty(result)
		l.n.Inject(otherAddrV3, clientAddrV3, []byte("independent"))
		l.close()
		a.Error(<-result)
		a.ErrorIs(<-other.settled, errV3Uncertain)
		a.Nil(l.owner.c.keys)
		a.Empty(l.owner.live)
		a.Empty(l.owner.results.waiting)
		a.Empty(l.owner.late)
		a.EqualValues(2, l.owner.c.tx.records)
		<-state.changed
		a.False(statusV3(t, l.owner, h).available)
		e.release()
		pc := e.PacketConn()
		a.NoError(pc.SetReadDeadline(time.Now().Add(time.Second)))
		receivedV3(t, pc, otherAddrV3, []byte("independent"))
		goal := pinTargetV3(t, serverAddrV3, l.driver.role)
		goal.Automatic = true
		p := pinOpenV3(t, l.driver, pinBeginV3(t, l.local.Brokers, goal, attest.PublicIdentity{}))
		a.NoError(p.automate())
		a.Equal(p.channel.Socket, l.channel.Socket)
		a.NotEqual(p.channel.Attempt, l.channel.Attempt)
		_, err := p.owner.take(t.Context(), h)
		a.ErrorIs(err, errV3Association)
		l.pinnedV3 = p
		l.offer(t, 10*time.Minute)
	})
}

// Run the scheduler one reservation at a time. Use two authenticated
// live registrations, plus a full FIFO of already-validated receipts.
// Continuous duplicate delivery cannot monopolize the writer.
func TestV3PinnedRunRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, _, p := pinListenerV3(t)
		o := p.owner
		for i := range 2 {
			h := p.register(t, listenerV3(i+1), time.Time{})
			p.next(t, h, v3Registered)
			a.NoError(o.cancel(h))
		}
		notices := make([]v3Operation, v3HandleLimit)
		func() {
			o.c.mu.Lock()
			defer o.c.mu.Unlock()
			for i := range notices {
				reg := listenerV3(3 + i)
				var err error
				reg.v3Tuple, err = o.ids.createTuple()
				a.NoError(err)
				op := examplesV3()[7].op
				op.v3Tuple = reg.v3Tuple
				op.match.value[2] = byte(i)
				o.remember(v3Association{
					addresses: o.policy, channel: o.c.id, self: clientAddrV3, register: reg,
				}, time.Now())
				o.receipt(op)
				notices[i] = op
			}
		}()
		runner := &pinRunV3{p: p}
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
				a.Equal(v3Withdraw, o.live[uint64(i+1)].change.reg.assoc.current.kind)
			}
			tick()
			a.Nil(o.late[op.create].Value.(*v3Receipt).pending)
			a.Equal(notices[0].create, o.receipts.Front().Value.(*v3Receipt).assoc.register.create)
			o.c.mu.Lock()
			o.receipt(op)
			o.c.mu.Unlock()
		}
		a.Equal(start.operation+2, o.ids.operation)
		a.Equal(start.create, o.ids.create)
		// An ACK cursor pointing to a removed entry must not strand
		// the first receipt added after expiry.
		o.c.mu.Lock()
		o.expire(time.Now().Add(v3MatchWait))
		left := o.receipts.Len()
		reg := listenerV3(501)
		reg.v3Tuple = v3Tuple{501, 1, 601}
		op := examplesV3()[7].op
		op.v3Tuple = reg.v3Tuple
		o.remember(v3Association{addresses: o.policy, channel: o.c.id, self: clientAddrV3, register: reg}, time.Now())
		ticket := o.receipt(op)
		o.c.mu.Unlock()
		a.Zero(left)
		a.Same(ticket, runner.nextAck())
	})
}

// Measure a complete no-work scan with a full set of genuine offers.
// Keep connection, issuance, registration and replies outside the loop.
func BenchmarkV3PinnedRunInspect(b *testing.B) {
	l := invitingListenerV3(b)
	l.owner.c.mu.Lock()
	l.owner.results = newResultsV3()
	l.owner.c.mu.Unlock()
	for range v3HandleLimit {
		l.create(b, 10*time.Minute)
	}
	runner := &pinRunV3{p: l.pinnedV3}
	b.ReportAllocs()
	for b.Loop() {
		if runner.inspect(true).IsZero() {
			b.Fatal("channel retired")
		}
	}
}

func TestV3PinnedRunReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		l := runningListenerV3(t)
		h, text := l.offer(t, 10*time.Minute)
		other, _ := l.offer(t, 10*time.Minute)
		e := l.driver.endpoint
		a.NoError(e.acquire(t.Context(), true, time.Time{}))
		d, dh := l.connectDial(t, text)
		a.True(statusV3(t, l.owner, h).available)
		a.NoError(l.owner.cancel(other))
		synctest.Wait()
		alt := netip.MustParseAddrPort("198.51.100.2:3001")
		fresh := otherDeploymentV3(t)
		serveAsV3(t, socketV3(t, l.n, alt), fresh.Broker())
		goal := pinTargetV3(t, alt, engine.V3TestListen)
		b := l.local.Brokers
		q, err := b.Replace(t.Context(), goal, fresh.Identity())
		a.NoError(err)
		setup, err := b.Approve(q, fresh.Identity())
		a.NoError(err)
		a.True(statusV3(t, l.owner, h).available)
		next := pinEndpointV3(t, socketV3(t, l.n, netip.MustParseAddrPort("192.0.2.98:4512")), alt, goal.Role)
		current := pinOpenV3(t, next, setup)
		<-l.done
		e.release()
		a.Nil(l.owner.c.keys)
		a.ErrorIs(<-other.settled, errV3Uncertain)
		a.Empty(l.owner.results.waiting)
		a.EqualValues(2, l.owner.c.tx.records)
		_, err = l.owner.take(t.Context(), h)
		a.ErrorIs(err, errV3Closed)
		a.NoError(current.automate())
		_, err = current.owner.take(t.Context(), h)
		a.ErrorIs(err, errV3Association)
		_, err = d.owner.take(t.Context(), dh)
		a.NoError(err)
		_, err = current.invite(t.Context(), uint64(time.Now().Unix()+600))
		a.NoError(err)
		synctest.Wait()
		a.Len(current.owner.live, 1)
	})
}
