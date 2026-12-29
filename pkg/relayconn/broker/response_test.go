package broker

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func (p ownerPeer) fakeReply(t testing.TB, op operation, use byte) []byte {
	t.Helper()
	return seal(t, p.service, operationBytes(t, op, use))
}

func TestOwnerLateMatch(t *testing.T) {
	for _, why := range []string{"timeout", "cancel", "withdrawing", "discovery", "unknown", "invitation"} {
		t.Run(why, func(t *testing.T) {
			a := require.New(t)
			r, clock := testRegistry(t, registryCaps())
			l, d := ownerPair(t, r, clock)
			op := testRegister(1, roleListen, useOnce)
			if why == "invitation" {
				op.expiry = uint64(clock.Now().Unix()) + 5
			}
			req := l.intent(t, op)
			if why == "discovery" {
				req.discovery = clock.Now().Add(5 * time.Second)
				req.permit.original = req
			}
			h, packet, err := l.owner.begin(req)
			a.NoError(err)
			grant := l.send(t, packet).sender
			first := l.packet(t, grant)
			if why == "withdrawing" {
				_, err := l.owner.receive(l.owner.route, first)
				a.NoError(err)
			}
			_, replies := d.start(t, redeem(op, grant.result.body, 1))
			d.ack(t, d.accept(t, replies.sender))
			delayed := l.packet(t, replies.waiting)
			match := replies.waiting.result.body
			switch why {
			case "timeout":
				clock.move(matchWait)
			case "cancel":
				a.ErrorIs(l.owner.cancel(h), errUncertain)
			case "withdrawing":
				a.NoError(l.owner.cancel(h))
				withdraw, _, err := l.owner.step()
				a.NoError(err)
				r.discard(l.send(t, withdraw).sender)
			case "unknown":
				refusal := refusalFor(grant.result.body.opTuple, unknown)
				e, err := l.owner.receive(l.owner.route, l.fakeReply(t, refusal, useOnce))
				a.NoError(err)
				a.EqualValues(unknown, e.decision.reason)
			default:
				clock.move(5 * time.Second)
			}
			event, err := l.owner.receive(l.owner.route, delayed)
			a.NoError(err)
			a.Nil(event.handle)
			a.Zero(event.response)
			a.Zero(event.delivery)
			a.NotNil(event.ack)
			a.Empty(l.owner.live)
			a.ErrorIs(<-h.settled, errUncertain)
			if why == "cancel" || why == "withdrawing" {
				a.ErrorIs(h.cause, context.Canceled)
			}
			// A changed match may never supersede this first receipt.
			for field := range 5 {
				bad := match
				switch field {
				case 0:
					bad.instance.value[0]++
				case 1:
					bad.ref.value[0]++
				case 2:
					bad.match.value[0]++
				case 3:
					bad.expiry--
				case 4:
					bad.peer = netip.AddrPortFrom(otherAddr.Addr(), 9910)
				}
				_, err := l.owner.receive(l.owner.route, l.fakeReply(t, bad, useOnce))
				a.ErrorIs(err, errAssociation)
			}
			if why != "withdrawing" {
				_, err = l.owner.receive(l.owner.route, first)
				a.ErrorIs(err, errAssociation)
			}
			// A fresh authenticated repeat can supersede a lost ACK
			// ticket. It never extends terminal retention.
			clock.move(time.Second)
			again, err := l.owner.receive(l.owner.route, l.fakeReply(t, match, useOnce))
			a.NoError(err)
			a.NotNil(again.ack)
			a.Nil(again.handle)
			_, err = l.owner.acknowledge(event.ack)
			a.ErrorIs(err, errAssociation)
			ack, err := l.owner.acknowledge(again.ack)
			a.NoError(err)
			body, err := l.service.open(l.service.ch.route, ack.wire)
			a.NoError(err)
			decoded, err := decodeOperation(body, c2S, useOnce)
			a.NoError(err)
			a.Equal(testAck(match), decoded)
			clock.move(matchWait - time.Second)
			_, err = l.owner.receive(l.owner.route, l.fakeReply(t, match, useOnce))
			a.ErrorIs(err, errExpired)
			a.Empty(l.owner.late)
		})
	}
}

func TestOwnerUnsupportedRefusal(t *testing.T) {
	a := require.New(t)
	r, clock := testRegistry(t, registryCaps())
	l, _ := ownerPair(t, r, clock)
	h, grant := l.start(t, testListener(1))
	r.discard(grant.sender)
	other, pending := l.start(t, testListener(2))
	op := refusalFor(grant.sender.result.body.opTuple, invalid)
	body := operationBytes(t, op, useReusable)
	body[operationPrefix] = 9
	wrong := append([]byte(nil), body...)
	wrong[operationPrefix-1]++
	for _, b := range [][]byte{body[:operationPrefix], append(body, 1), wrong} {
		_, err := l.owner.receive(l.owner.route, seal(t, l.service, b))
		a.ErrorIs(err, errOperation)
		a.Len(l.owner.live, 2)
	}
	wire := seal(t, l.service, body)
	wire[len(wire)-1]++
	_, err := l.owner.receive(l.owner.route, wire)
	a.ErrorIs(err, errTag)
	a.Len(l.owner.live, 2)
	_, err = l.owner.receive(l.owner.route, seal(t, l.service, body))
	a.ErrorIs(err, errOperation)
	a.ErrorIs(<-h.settled, errOperation)
	a.Len(l.owner.live, 1)
	a.Same(other, l.accept(t, pending.sender).handle)
	a.NotNil(l.owner.c.keys)
}

func TestOwnerConcurrentDelivery(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l, d := ownerPair(t, r, now)
	op := testListener(1)
	h, grant := l.start(t, op)
	first := l.packet(t, grant.sender)
	op.role = roleDial
	_, replies := d.start(t, op)
	d.ack(t, d.accept(t, replies.sender))
	match := replies.waiting.result.body
	wires := [][]byte{l.packet(t, replies.waiting)}
	for range 15 {
		wires = append(wires, l.fakeReply(t, match, useReusable))
	}
	var wg sync.WaitGroup
	results := make(chan channelEvent, len(wires))
	for _, wire := range wires {
		wg.Go(func() {
			e, err := l.owner.receive(l.owner.route, wire)
			if err != nil {
				t.Error(err)
			}
			results <- e
		})
	}
	wg.Wait()
	close(results)
	delivered, sent := 0, 0
	for e := range results {
		if e.handle != nil {
			a.Same(h, e.handle)
			a.Equal(match, e.response)
			a.Equal(now.Now(), e.delivery.accepted)
			delivered++
		}
		a.NotNil(e.ack)
		packet, err := l.owner.acknowledge(e.ack)
		if err == nil {
			a.Zero(l.send(t, packet))
			sent++
		} else {
			a.ErrorIs(err, errAssociation)
		}
		a.Equal("[redacted]", fmt.Sprintf("%#v", e))
	}
	a.Equal(1, delivered)
	a.Equal(1, sent)
	a.Empty(r.retries)
	_, err := l.owner.receive(l.owner.route, first)
	a.ErrorIs(err, errAssociation)
	a.ErrorIs(l.owner.cancel(h), errAssociation)
}

func TestOwnerReceiptOverflow(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l, _ := ownerPair(t, r, now)
	o := l.owner
	keep, grant := l.start(t, testListener(1))
	l.accept(t, grant.sender)
	var old, current operation
	for i := range handleLimit + 1 {
		reg := testListener(i + 2)
		req := l.intent(t, reg)
		h, _, err := o.begin(req)
		a.NoError(err)
		a.ErrorIs(o.cancel(h), errUncertain)
		_, _, err = o.begin(req)
		a.ErrorIs(err, errTrust)
		current = examples()[7].op
		current.create, current.operation = h.create, h.create
		if i == 0 {
			old = current
		}
	}
	a.Len(o.late, handleLimit)
	_, err := o.receive(o.route, l.fakeReply(t, old, useReusable))
	a.ErrorIs(err, errAssociation)
	only, err := o.receive(o.route, l.fakeReply(t, current, useReusable))
	a.NoError(err)
	a.Nil(only.handle)
	a.NotNil(only.ack)
	now.move(matchWait)
	_, err = o.acknowledge(only.ack)
	a.ErrorIs(err, errExpired)
	reply := l.tick(t)
	a.Same(keep, l.accept(t, reply.sender).handle)
	a.Empty(o.late)
}

func TestOwnerContradictoryDelivery(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l, _ := ownerPair(t, r, now)
	op := testListener(1)
	h, first := l.start(t, op)
	grant := l.accept(t, first.sender)
	refused, second := l.start(t, op)
	reply := l.accept(t, second.sender)
	a.EqualValues(busy, reply.response.reason)
	a.ErrorIs(<-refused.settled, errDenied)
	a.NoError(l.owner.cancel(h))
	a.EqualValues(opWithdrawn, l.accept(t, l.tick(t).sender).response.kind)
	a.NoError(<-h.settled)
	for _, creation := range []operation{grant.response, reply.response} {
		match := examples()[7].op
		match.opTuple = creation.opTuple
		match.ref = grant.response.ref
		e, err := l.owner.receive(l.owner.route, l.fakeReply(t, match, useReusable))
		a.ErrorIs(err, errAssociation)
		a.Zero(e)
	}
	a.Empty(l.owner.late)
}

func TestOwnerCancellationVersusDelivery(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	l, _ := ownerPair(t, r, now)
	o := l.owner
	for i := range 32 {
		h, _, err := o.begin(l.intent(t, testListener(i+1)))
		a.NoError(err)
		match := examples()[7].op
		match.opTuple = o.live[h.create].change.reg.assoc.register.opTuple
		match.match.value[1] = byte(i)
		wire := l.fakeReply(t, match, useReusable)
		start := make(chan struct{})
		cancelled := make(chan error, 1)
		go func() {
			<-start
			cancelled <- o.cancel(h)
		}()
		close(start)
		event, err := o.receive(o.route, wire)
		a.NoError(err)
		a.NotNil(event.ack)
		if event.handle == nil {
			a.ErrorIs(<-cancelled, errUncertain)
			a.ErrorIs(<-h.settled, errUncertain)
			a.Zero(event.delivery)
		} else {
			a.Same(h, event.handle)
			a.ErrorIs(<-cancelled, errAssociation)
			a.NoError(<-h.settled)
			a.Equal(now.Now(), event.delivery.accepted)
		}
		a.Empty(o.live)
	}
}

func TestOwnerExpiredAtDispatch(t *testing.T) {
	a := require.New(t)
	for _, age := range []bool{true, false} {
		r, now := testRegistry(t, registryCaps())
		l, _ := ownerPair(t, r, now)
		o := l.owner
		h, grant := l.start(t, testListener(1))
		r.discard(grant.sender)
		match := examples()[7].op
		match.peer = netip.MustParseAddrPort("100.64.1.1:2001")
		e, err := o.receive(o.route, l.fakeReply(t, match, useReusable))
		a.ErrorIs(err, errDestination)
		a.Zero(e)
		match.peer = otherAddr
		wire := l.fakeReply(t, match, useReusable)
		if age {
			o.c.limits.age = 30
		}
		at := now.Now().Add(matchWait)
		// Reach the exact cutoff after successful record opening.
		n := 0
		now.source = func() time.Time {
			n++
			if n < 4 {
				return at.Add(-1)
			}
			return at
		}
		e, err = o.receive(o.route, wire)
		if age {
			a.ErrorIs(err, errClosed)
			a.Zero(e)
			a.Nil(o.c.keys)
		} else {
			a.NoError(err)
			a.NotNil(e.ack)
			a.Nil(e.handle)
			a.Zero(e.delivery)
			a.NotNil(o.c.keys)
		}
		a.ErrorIs(<-h.settled, errUncertain)
	}
}
