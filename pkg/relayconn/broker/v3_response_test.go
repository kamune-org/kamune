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

func (p ownerPeerV3) fakeReply(t testing.TB, op v3Operation, use byte) []byte {
	t.Helper()
	return sealV3(t, p.service, operationBytesV3(t, op, use))
}

func TestV3OwnerLateMatch(t *testing.T) {
	for _, why := range []string{"timeout", "cancel", "withdrawing", "discovery", "unknown", "invitation"} {
		t.Run(why, func(t *testing.T) {
			a := require.New(t)
			r, clock := registryV3(t, registryCapsV3())
			l, d := ownerPairV3(t, r, clock)
			op := registerV3(1, v3Listen, v3Once)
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
			_, replies := d.start(t, redeemV3(op, grant.result.body, 1))
			d.ack(t, d.accept(t, replies.sender))
			delayed := l.packet(t, replies.waiting)
			match := replies.waiting.result.body
			switch why {
			case "timeout":
				clock.move(v3MatchWait)
			case "cancel":
				a.ErrorIs(l.owner.cancel(h), errV3Uncertain)
			case "withdrawing":
				a.NoError(l.owner.cancel(h))
				withdraw, _, err := l.owner.step()
				a.NoError(err)
				r.discard(l.send(t, withdraw).sender)
			case "unknown":
				refusal := refusalV3(grant.result.body.v3Tuple, v3Unknown)
				e, err := l.owner.receive(l.owner.route, l.fakeReply(t, refusal, v3Once))
				a.NoError(err)
				a.EqualValues(v3Unknown, e.decision.reason)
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
			a.ErrorIs(<-h.settled, errV3Uncertain)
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
					bad.peer = netip.AddrPortFrom(otherAddrV3.Addr(), 9910)
				}
				_, err := l.owner.receive(l.owner.route, l.fakeReply(t, bad, v3Once))
				a.ErrorIs(err, errV3Association)
			}
			if why != "withdrawing" {
				_, err = l.owner.receive(l.owner.route, first)
				a.ErrorIs(err, errV3Association)
			}
			// A fresh authenticated repeat can supersede a lost ACK
			// ticket. It never extends terminal retention.
			clock.move(time.Second)
			again, err := l.owner.receive(l.owner.route, l.fakeReply(t, match, v3Once))
			a.NoError(err)
			a.NotNil(again.ack)
			a.Nil(again.handle)
			_, err = l.owner.acknowledge(event.ack)
			a.ErrorIs(err, errV3Association)
			ack, err := l.owner.acknowledge(again.ack)
			a.NoError(err)
			body, err := l.service.open(l.service.ch.route, ack.wire)
			a.NoError(err)
			decoded, err := decodeOperationV3(body, v3C2S, v3Once)
			a.NoError(err)
			a.Equal(ackV3(match), decoded)
			clock.move(v3MatchWait - time.Second)
			_, err = l.owner.receive(l.owner.route, l.fakeReply(t, match, v3Once))
			a.ErrorIs(err, errV3Expired)
			a.Empty(l.owner.late)
		})
	}
}

func TestV3OwnerUnsupportedRefusal(t *testing.T) {
	a := require.New(t)
	r, clock := registryV3(t, registryCapsV3())
	l, _ := ownerPairV3(t, r, clock)
	h, grant := l.start(t, listenerV3(1))
	r.discard(grant.sender)
	other, pending := l.start(t, listenerV3(2))
	op := refusalV3(grant.sender.result.body.v3Tuple, v3Invalid)
	body := operationBytesV3(t, op, v3Reuse)
	body[v3Prefix] = 9
	wrong := append([]byte(nil), body...)
	wrong[v3Prefix-1]++
	for _, b := range [][]byte{body[:v3Prefix], append(body, 1), wrong} {
		_, err := l.owner.receive(l.owner.route, sealV3(t, l.service, b))
		a.ErrorIs(err, errV3Operation)
		a.Len(l.owner.live, 2)
	}
	wire := sealV3(t, l.service, body)
	wire[len(wire)-1]++
	_, err := l.owner.receive(l.owner.route, wire)
	a.ErrorIs(err, errV3Tag)
	a.Len(l.owner.live, 2)
	_, err = l.owner.receive(l.owner.route, sealV3(t, l.service, body))
	a.ErrorIs(err, errV3Operation)
	a.ErrorIs(<-h.settled, errV3Operation)
	a.Len(l.owner.live, 1)
	a.Same(other, l.accept(t, pending.sender).handle)
	a.NotNil(l.owner.c.keys)
}

func TestV3OwnerConcurrentDelivery(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l, d := ownerPairV3(t, r, now)
	op := listenerV3(1)
	h, grant := l.start(t, op)
	first := l.packet(t, grant.sender)
	op.role = v3Dial
	_, replies := d.start(t, op)
	d.ack(t, d.accept(t, replies.sender))
	match := replies.waiting.result.body
	wires := [][]byte{l.packet(t, replies.waiting)}
	for range 15 {
		wires = append(wires, l.fakeReply(t, match, v3Reuse))
	}
	var wg sync.WaitGroup
	results := make(chan v3Event, len(wires))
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
			a.ErrorIs(err, errV3Association)
		}
		a.Equal("[redacted]", fmt.Sprintf("%#v", e))
	}
	a.Equal(1, delivered)
	a.Equal(1, sent)
	a.Empty(r.retries)
	_, err := l.owner.receive(l.owner.route, first)
	a.ErrorIs(err, errV3Association)
	a.ErrorIs(l.owner.cancel(h), errV3Association)
}

func TestV3OwnerReceiptOverflow(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l, _ := ownerPairV3(t, r, now)
	o := l.owner
	keep, grant := l.start(t, listenerV3(1))
	l.accept(t, grant.sender)
	var old, current v3Operation
	for i := range v3HandleLimit + 1 {
		reg := listenerV3(i + 2)
		req := l.intent(t, reg)
		h, _, err := o.begin(req)
		a.NoError(err)
		a.ErrorIs(o.cancel(h), errV3Uncertain)
		_, _, err = o.begin(req)
		a.ErrorIs(err, errV3Trust)
		current = examplesV3()[7].op
		current.create, current.operation = h.create, h.create
		if i == 0 {
			old = current
		}
	}
	a.Len(o.late, v3HandleLimit)
	_, err := o.receive(o.route, l.fakeReply(t, old, v3Reuse))
	a.ErrorIs(err, errV3Association)
	only, err := o.receive(o.route, l.fakeReply(t, current, v3Reuse))
	a.NoError(err)
	a.Nil(only.handle)
	a.NotNil(only.ack)
	now.move(v3MatchWait)
	_, err = o.acknowledge(only.ack)
	a.ErrorIs(err, errV3Expired)
	reply := l.tick(t)
	a.Same(keep, l.accept(t, reply.sender).handle)
	a.Empty(o.late)
}

func TestV3OwnerContradictoryDelivery(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l, _ := ownerPairV3(t, r, now)
	op := listenerV3(1)
	h, first := l.start(t, op)
	grant := l.accept(t, first.sender)
	refused, second := l.start(t, op)
	reply := l.accept(t, second.sender)
	a.EqualValues(v3Busy, reply.response.reason)
	a.ErrorIs(<-refused.settled, errV3Denied)
	a.NoError(l.owner.cancel(h))
	a.EqualValues(v3Withdrawn, l.accept(t, l.tick(t).sender).response.kind)
	a.NoError(<-h.settled)
	for _, creation := range []v3Operation{grant.response, reply.response} {
		match := examplesV3()[7].op
		match.v3Tuple = creation.v3Tuple
		match.ref = grant.response.ref
		e, err := l.owner.receive(l.owner.route, l.fakeReply(t, match, v3Reuse))
		a.ErrorIs(err, errV3Association)
		a.Zero(e)
	}
	a.Empty(l.owner.late)
}

func TestV3OwnerCancellationVersusDelivery(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	l, _ := ownerPairV3(t, r, now)
	o := l.owner
	for i := range 32 {
		h, _, err := o.begin(l.intent(t, listenerV3(i+1)))
		a.NoError(err)
		match := examplesV3()[7].op
		match.v3Tuple = o.live[h.create].change.reg.assoc.register.v3Tuple
		match.match.value[1] = byte(i)
		wire := l.fakeReply(t, match, v3Reuse)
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
			a.ErrorIs(<-cancelled, errV3Uncertain)
			a.ErrorIs(<-h.settled, errV3Uncertain)
			a.Zero(event.delivery)
		} else {
			a.Same(h, event.handle)
			a.ErrorIs(<-cancelled, errV3Association)
			a.NoError(<-h.settled)
			a.Equal(now.Now(), event.delivery.accepted)
		}
		a.Empty(o.live)
	}
}

func TestV3OwnerExpiredAtDispatch(t *testing.T) {
	a := require.New(t)
	for _, age := range []bool{true, false} {
		r, now := registryV3(t, registryCapsV3())
		l, _ := ownerPairV3(t, r, now)
		o := l.owner
		h, grant := l.start(t, listenerV3(1))
		r.discard(grant.sender)
		match := examplesV3()[7].op
		match.peer = netip.MustParseAddrPort("100.64.1.1:2001")
		e, err := o.receive(o.route, l.fakeReply(t, match, v3Reuse))
		a.ErrorIs(err, errV3Destination)
		a.Zero(e)
		match.peer = otherAddrV3
		wire := l.fakeReply(t, match, v3Reuse)
		if age {
			o.c.limits.age = 30
		}
		at := now.Now().Add(v3MatchWait)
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
			a.ErrorIs(err, errV3Closed)
			a.Zero(e)
			a.Nil(o.c.keys)
		} else {
			a.NoError(err)
			a.NotNil(e.ack)
			a.Nil(e.handle)
			a.Zero(e.delivery)
			a.NotNil(o.c.keys)
		}
		a.ErrorIs(<-h.settled, errV3Uncertain)
	}
}
