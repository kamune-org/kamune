package broker

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOperationBudgetOpening(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	s := service(t, now, setupCaps())
	client := probePeer(t, s, clientAddr)
	p := client.join(t)
	r, c := s.registry, p.service.ch
	account := r.byID[c.id]
	r.limits.requests.ip[candidateWork] = 4
	reg := testRegister(1, roleListen, useReusable)
	wire := requestWire(t, p.client, reg)
	reject := func(route wireRoute, raw []byte, want error) {
		t.Helper()
		out, err := s.record(route, raw)
		a.ErrorIs(err, want)
		a.Zero(out)
	}
	route := c.route
	route.socket++
	reject(route, wire, errSource)
	reject(c.route, client.confirm, errFlight)
	reject(c.route, wire[:headerSize], errWire)
	a.Zero(r.rates.global.used)

	// These candidates have a record shape. None may spend a
	// channel allowance, create an operation ID or allocate a slot.
	route = c.route
	route.remote = otherAddr
	reject(route, wire, errSource)
	unknown := bytes.Clone(wire)
	unknown[6]++
	reject(c.route, unknown, errClosed)
	bad := bytes.Clone(wire)
	bad[len(bad)-1]++
	reject(c.route, bad, errTag)
	reject(c.route, seal(t, p.client, []byte{opRegister}), errOperation)
	reject(c.route, wire, errLimit)
	a.Equal(setupCost{candidateWork: 4}, r.rates.global.used)
	a.Empty(account.work)
	a.Zero(account.meter.used)
	a.Zero(r.history.count)
	a.Empty(r.waiting)
	a.EqualValues(1, c.rx.records)
	now.move(time.Second)
	out, err := s.record(c.route, wire)
	a.NoError(err)
	reject(c.route, wire, errReplay)
	p.read(t, out.sender, useReusable)
	a.EqualValues(1, account.meter.used[registerWork])
	a.EqualValues(2, r.rates.global.used[candidateWork])
	a.EqualValues(1, r.history.count)
	s.close()
	reject(c.route, wire, errClosed)
}

func TestOperationBudgetIsolatesCreation(t *testing.T) {
	a := require.New(t)
	l := registryCaps()
	l.requests.channel[registerWork] = workPerCreate + 1
	r, now := testRegistry(t, l)
	p := joinRegistry(t, r, now, clientAddr)
	c := p.service.ch
	account := r.byID[c.id]
	op := testRegister(1, roleListen, useReusable)
	result := p.submit(t, op).sender.result
	// Deliberately lose the initial packet, then repeat the same
	// request through the per-creation allowance.
	for range workPerCreate - 1 {
		retry := p.submit(t, op).sender
		a.Equal(result, retry.result)
		r.discard(retry)
	}
	_, err := p.request(t, op)
	a.ErrorIs(err, errLimit)
	a.EqualValues(workPerCreate, r.rates.global.used[registerWork])
	a.EqualValues(workPerCreate, account.meter.used[registerWork])
	a.Equal(1, r.history.count)
	a.Len(account.work, 1)
	second := testRegister(2, roleListen, useReusable)
	second.rid.value[0]++
	p.single(t, second, useReusable)
	third := testRegister(3, roleListen, useReusable)
	third.rid.value[0] += 2
	raw := requestWire(t, p.client, third)
	_, err = r.receive(c, c.route, raw)
	a.ErrorIs(err, errLimit)
	a.Equal(2, r.history.count)
	a.EqualValues(2, account.journal.creates.top)
	a.Len(r.waiting, 2)
	a.Len(account.work, 2)
	now.move(time.Second)
	a.NoError(r.sweep())
	a.Nil(account.work)
	a.Empty(account.queued)
	// Once authenticated, even an over-budget operation spent its
	// record. A fresh record can still carry the original request.
	_, err = r.receive(c, c.route, raw)
	a.ErrorIs(err, errReplay)
	a.EqualValues(opRegistered, p.single(t, third, useReusable).kind)
	a.Equal(result.body, p.single(t, op, useReusable))
	a.Equal(3, r.history.count)
}

func TestOperationBudgetQueue(t *testing.T) {
	for _, scope := range []string{"service", "channel", "creation"} {
		t.Run(scope, func(t *testing.T) {
			a := require.New(t)
			cfg := registryCaps()
			switch scope {
			case "service":
				cfg.outbound = 4
			case "channel":
				cfg.channelQueue = 4
			}
			r, now := testRegistry(t, cfg)
			p := joinRegistry(t, r, now, clientAddr)
			account := r.byID[p.service.ch.id]
			reg := testRegister(1, roleListen, useReusable)
			grant := p.single(t, reg, useReusable)
			now.move(900 * time.Millisecond)
			other := testRegister(2, roleListen, useReusable)
			other.rid.value[0]++
			first := p.submit(t, other).sender
			second := p.submit(t, other).sender
			a.NotNil(first.ticket)
			a.NotNil(second.ticket)
			now.move(200 * time.Millisecond)
			a.NoError(r.sweep())
			a.Equal(2, r.ordinary)
			a.Equal(2, account.ordinary)
			a.Zero(p.submit(t, other))
			if scope != "creation" {
				a.Zero(p.submit(t, reg))
			}
			// A renewal uses the protected half even though its
			// response has the same Registered kind as creation.
			refresh := testMutation(opRefresh, reg, grant, 2)
			renew := p.submit(t, refresh).sender
			copyRenew := p.submit(t, refresh).sender
			a.NotNil(renew.ticket)
			a.NotNil(copyRenew.ticket)
			a.Zero(p.submit(t, refresh))
			a.Equal(4, r.outbound.Len())
			a.Equal(2, r.ordinary)
			a.Equal(classCounts{0, 2}, account.queued[reg.create])
			a.Equal(classCounts{2, 0}, account.queued[other.create])
			p.read(t, renew, useReusable)
			r.discard(copyRenew)
			r.discard(copyRenew)
			p.read(t, first, useReusable)
			r.detach(p.service.ch)
			a.Empty(account.queued)
			a.Empty(account.pending)
			a.Zero(account.ordinary)
			a.Zero(r.ordinary)
			a.Zero(r.outbound.Len())
		})
	}
}

func TestOperationBudgetBytes(t *testing.T) {
	for _, scope := range []string{"channel", "ip", "subnet", "service"} {
		t.Run(scope, func(t *testing.T) {
			a := require.New(t)
			l := registryCaps()
			rates := &l.requests
			limit := map[string]*setupCost{
				"channel": &rates.channel, "ip": &rates.ip,
				"subnet": &rates.subnet, "service": &rates.global,
			}[scope]
			// A protected reusable Registered is exactly 97 bytes.
			limit[payloadBytes], limit[ordinaryBytes] = 194, 97
			r, now := testRegistry(t, l)
			p := joinRegistry(t, r, now, clientAddr)
			c := p.service.ch
			account := r.byID[c.id]
			reg := testRegister(1, roleListen, useReusable)
			first := p.single(t, reg, useReusable)
			other := testRegister(2, roleListen, useReusable)
			other.rid.value[0]++
			lost := p.submit(t, other).sender
			before := account.meter.used
			packet, err := r.seal(lost)
			a.ErrorIs(err, errLimit)
			a.Zero(packet)
			a.Equal(before, account.meter.used)
			_, err = r.seal(lost)
			a.ErrorIs(err, errAssociation)
			a.Empty(account.queued)
			a.EqualValues(1, c.tx.records)
			a.Len(r.waiting, 2)
			a.Equal(2, r.history.count)
			renew := testMutation(opRefresh, reg, first, 2)
			granted := p.single(t, renew, useReusable)
			a.Equal(renew.opTuple, granted.opTuple)
			a.EqualValues(194, r.rates.global.used[payloadBytes])
			a.EqualValues(97, r.rates.global.used[ordinaryBytes])
			a.EqualValues(2, c.tx.records)
			// Maintenance may consume all bytes but cannot exceed
			// the combined limit. Loss does not make it a new mutation.
			retry := p.submit(t, renew).sender
			_, err = r.seal(retry)
			a.ErrorIs(err, errLimit)
			a.EqualValues(2, c.tx.records)
			a.Zero(r.ordinary)
			now.move(time.Second)
			recovered := p.submit(t, other).sender
			a.Equal(lost.result, recovered.result)
			a.Equal(lost.result.body, p.read(t, recovered, useReusable))
			a.Equal(granted, p.single(t, renew, useReusable))
			a.Equal(3, r.history.count)
		})
	}
}

func TestOperationBudgetACK(t *testing.T) {
	a := require.New(t)
	l := registryCaps()
	l.requests.channel[mutationWork] = 1
	r, now := testRegistry(t, l)
	left, right := deliveryPair(t, r, now)
	paired := matchPair(t, left, right, 1)
	ack := testAck(paired.waiting.result.body)
	wrong := ack
	wrong.match.value[0]++
	_, err := left.request(t, wrong)
	a.ErrorIs(err, errAssociation)
	_, err = left.request(t, ack)
	a.ErrorIs(err, errLimit)
	a.Len(r.retries, 2)
	a.Equal(2, r.ordinary)
	a.Zero(right.submit(t, testAck(paired.sender.result.body)))
	a.Len(r.retries, 1)
	a.Equal(1, r.ordinary)
	now.move(time.Second)
	a.Zero(left.submit(t, ack))
	a.Empty(r.retries)
	a.Zero(r.ordinary)
	a.Zero(r.outbound.Len())
}

func TestOperationBudgetSharedMapping(t *testing.T) {
	a := require.New(t)
	l := registryCaps()
	l.requests.ip[registerWork] = 2
	r, now := testRegistry(t, l)
	first, second := deliveryPair(t, r, now)
	reg := testRegister(1, roleListen, useReusable)
	grant := first.single(t, reg, useReusable)
	other := reg
	other.rid.value[1]++
	second.single(t, other, useReusable)
	_, err := second.request(t, other)
	a.ErrorIs(err, errLimit)
	a.EqualValues(2, r.rates.global.used[registerWork])
	renew := testMutation(opRefresh, reg, grant, 2)
	a.Equal(renew.opTuple, first.single(t, renew, useReusable).opTuple)
	remove := testMutation(opWithdraw, reg, grant, 3)
	a.EqualValues(opWithdrawn, first.single(t, remove, useReusable).kind)
	a.EqualValues(2, r.rates.global.used[mutationWork])
	a.EqualValues(2*97, r.rates.global.used[ordinaryBytes])
	a.EqualValues(3*97+87, r.rates.global.used[payloadBytes])
	a.NotNil(r.waiting[other.rid])
	a.Nil(r.waiting[reg.rid])
}

func TestOperationBudgetClock(t *testing.T) {
	a := require.New(t)
	r, now := testRegistry(t, registryCaps())
	p := joinRegistry(t, r, now, clientAddr)
	c := p.service.ch
	raw := requestWire(t, p.client, testListener(1))
	now.move(-time.Nanosecond)
	_, err := r.receive(c, c.route, raw)
	a.ErrorIs(err, errClock)
	a.True(r.history.failed)
	now.move(time.Second)
	_, err = r.receive(c, c.route, raw)
	a.ErrorIs(err, errClock)
	a.Zero(c.rx)
	a.Empty(r.waiting)
}
