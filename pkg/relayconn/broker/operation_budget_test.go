package broker

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestV3OperationBudgetOpening(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	s := serviceV3(t, now, setupCapsV3())
	client := probePeerV3(t, s, clientAddrV3)
	p := client.join(t)
	r, c := s.registry, p.service.ch
	account := r.byID[c.id]
	r.limits.requests.ip[v3CandidateWork] = 4
	reg := registerV3(1, v3Listen, v3Reuse)
	wire := requestWireV3(t, p.client, reg)
	reject := func(route v3Route, raw []byte, want error) {
		t.Helper()
		out, err := s.record(route, raw)
		a.ErrorIs(err, want)
		a.Zero(out)
	}
	route := c.route
	route.socket++
	reject(route, wire, errV3Source)
	reject(c.route, client.confirm, errV3Flight)
	reject(c.route, wire[:v3Header], errV3Wire)
	a.Zero(r.rates.global.used)

	// These candidates have a record shape. None may spend a
	// channel allowance, create an operation ID or allocate a slot.
	route = c.route
	route.remote = otherAddrV3
	reject(route, wire, errV3Source)
	unknown := bytes.Clone(wire)
	unknown[6]++
	reject(c.route, unknown, errV3Closed)
	bad := bytes.Clone(wire)
	bad[len(bad)-1]++
	reject(c.route, bad, errV3Tag)
	reject(c.route, sealV3(t, p.client, []byte{v3Register}), errV3Operation)
	reject(c.route, wire, errV3Limit)
	a.Equal(v3Cost{v3CandidateWork: 4}, r.rates.global.used)
	a.Empty(account.work)
	a.Zero(account.meter.used)
	a.Zero(r.history.count)
	a.Empty(r.waiting)
	a.EqualValues(1, c.rx.records)
	now.move(time.Second)
	out, err := s.record(c.route, wire)
	a.NoError(err)
	reject(c.route, wire, errV3Replay)
	p.read(t, out.sender, v3Reuse)
	a.EqualValues(1, account.meter.used[v3RegisterWork])
	a.EqualValues(2, r.rates.global.used[v3CandidateWork])
	a.EqualValues(1, r.history.count)
	s.close()
	reject(c.route, wire, errV3Closed)
}

func TestV3OperationBudgetIsolatesCreation(t *testing.T) {
	a := require.New(t)
	l := registryCapsV3()
	l.requests.channel[v3RegisterWork] = v3WorkPerCreate + 1
	r, now := registryV3(t, l)
	p := joinRegistryV3(t, r, now, clientAddrV3)
	c := p.service.ch
	account := r.byID[c.id]
	op := registerV3(1, v3Listen, v3Reuse)
	result := p.submit(t, op).sender.result
	// Deliberately lose the initial packet, then repeat the same
	// request through the per-creation allowance.
	for range v3WorkPerCreate - 1 {
		retry := p.submit(t, op).sender
		a.Equal(result, retry.result)
		r.discard(retry)
	}
	_, err := p.request(t, op)
	a.ErrorIs(err, errV3Limit)
	a.EqualValues(v3WorkPerCreate, r.rates.global.used[v3RegisterWork])
	a.EqualValues(v3WorkPerCreate, account.meter.used[v3RegisterWork])
	a.Equal(1, r.history.count)
	a.Len(account.work, 1)
	second := registerV3(2, v3Listen, v3Reuse)
	second.rid.value[0]++
	p.single(t, second, v3Reuse)
	third := registerV3(3, v3Listen, v3Reuse)
	third.rid.value[0] += 2
	raw := requestWireV3(t, p.client, third)
	_, err = r.receive(c, c.route, raw)
	a.ErrorIs(err, errV3Limit)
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
	a.ErrorIs(err, errV3Replay)
	a.EqualValues(v3Registered, p.single(t, third, v3Reuse).kind)
	a.Equal(result.body, p.single(t, op, v3Reuse))
	a.Equal(3, r.history.count)
}

func TestV3OperationBudgetQueue(t *testing.T) {
	for _, scope := range []string{"service", "channel", "creation"} {
		t.Run(scope, func(t *testing.T) {
			a := require.New(t)
			cfg := registryCapsV3()
			switch scope {
			case "service":
				cfg.outbound = 4
			case "channel":
				cfg.channelQueue = 4
			}
			r, now := registryV3(t, cfg)
			p := joinRegistryV3(t, r, now, clientAddrV3)
			account := r.byID[p.service.ch.id]
			reg := registerV3(1, v3Listen, v3Reuse)
			grant := p.single(t, reg, v3Reuse)
			now.move(900 * time.Millisecond)
			other := registerV3(2, v3Listen, v3Reuse)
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
			refresh := mutationV3(v3Refresh, reg, grant, 2)
			renew := p.submit(t, refresh).sender
			copyRenew := p.submit(t, refresh).sender
			a.NotNil(renew.ticket)
			a.NotNil(copyRenew.ticket)
			a.Zero(p.submit(t, refresh))
			a.Equal(4, r.outbound.Len())
			a.Equal(2, r.ordinary)
			a.Equal(v3ClassCounts{0, 2}, account.queued[reg.create])
			a.Equal(v3ClassCounts{2, 0}, account.queued[other.create])
			p.read(t, renew, v3Reuse)
			r.discard(copyRenew)
			r.discard(copyRenew)
			p.read(t, first, v3Reuse)
			r.detach(p.service.ch)
			a.Empty(account.queued)
			a.Empty(account.pending)
			a.Zero(account.ordinary)
			a.Zero(r.ordinary)
			a.Zero(r.outbound.Len())
		})
	}
}

func TestV3OperationBudgetBytes(t *testing.T) {
	for _, scope := range []string{"channel", "ip", "subnet", "service"} {
		t.Run(scope, func(t *testing.T) {
			a := require.New(t)
			l := registryCapsV3()
			rates := &l.requests
			limit := map[string]*v3Cost{
				"channel": &rates.channel, "ip": &rates.ip,
				"subnet": &rates.subnet, "service": &rates.global,
			}[scope]
			// A protected reusable Registered is exactly 97 bytes.
			limit[v3PayloadBytes], limit[v3OrdinaryBytes] = 194, 97
			r, now := registryV3(t, l)
			p := joinRegistryV3(t, r, now, clientAddrV3)
			c := p.service.ch
			account := r.byID[c.id]
			reg := registerV3(1, v3Listen, v3Reuse)
			first := p.single(t, reg, v3Reuse)
			other := registerV3(2, v3Listen, v3Reuse)
			other.rid.value[0]++
			lost := p.submit(t, other).sender
			before := account.meter.used
			packet, err := r.seal(lost)
			a.ErrorIs(err, errV3Limit)
			a.Zero(packet)
			a.Equal(before, account.meter.used)
			_, err = r.seal(lost)
			a.ErrorIs(err, errV3Association)
			a.Empty(account.queued)
			a.EqualValues(1, c.tx.records)
			a.Len(r.waiting, 2)
			a.Equal(2, r.history.count)
			renew := mutationV3(v3Refresh, reg, first, 2)
			granted := p.single(t, renew, v3Reuse)
			a.Equal(renew.v3Tuple, granted.v3Tuple)
			a.EqualValues(194, r.rates.global.used[v3PayloadBytes])
			a.EqualValues(97, r.rates.global.used[v3OrdinaryBytes])
			a.EqualValues(2, c.tx.records)
			// Maintenance may consume all bytes but cannot exceed
			// the combined limit. Loss does not make it a new mutation.
			retry := p.submit(t, renew).sender
			_, err = r.seal(retry)
			a.ErrorIs(err, errV3Limit)
			a.EqualValues(2, c.tx.records)
			a.Zero(r.ordinary)
			now.move(time.Second)
			recovered := p.submit(t, other).sender
			a.Equal(lost.result, recovered.result)
			a.Equal(lost.result.body, p.read(t, recovered, v3Reuse))
			a.Equal(granted, p.single(t, renew, v3Reuse))
			a.Equal(3, r.history.count)
		})
	}
}

func TestV3OperationBudgetACK(t *testing.T) {
	a := require.New(t)
	l := registryCapsV3()
	l.requests.channel[v3MutationWork] = 1
	r, now := registryV3(t, l)
	left, right := deliveryPairV3(t, r, now)
	paired := matchPairV3(t, left, right, 1)
	ack := ackV3(paired.waiting.result.body)
	wrong := ack
	wrong.match.value[0]++
	_, err := left.request(t, wrong)
	a.ErrorIs(err, errV3Association)
	_, err = left.request(t, ack)
	a.ErrorIs(err, errV3Limit)
	a.Len(r.retries, 2)
	a.Equal(2, r.ordinary)
	a.Zero(right.submit(t, ackV3(paired.sender.result.body)))
	a.Len(r.retries, 1)
	a.Equal(1, r.ordinary)
	now.move(time.Second)
	a.Zero(left.submit(t, ack))
	a.Empty(r.retries)
	a.Zero(r.ordinary)
	a.Zero(r.outbound.Len())
}

func TestV3OperationBudgetSharedMapping(t *testing.T) {
	a := require.New(t)
	l := registryCapsV3()
	l.requests.ip[v3RegisterWork] = 2
	r, now := registryV3(t, l)
	first, second := deliveryPairV3(t, r, now)
	reg := registerV3(1, v3Listen, v3Reuse)
	grant := first.single(t, reg, v3Reuse)
	other := reg
	other.rid.value[1]++
	second.single(t, other, v3Reuse)
	_, err := second.request(t, other)
	a.ErrorIs(err, errV3Limit)
	a.EqualValues(2, r.rates.global.used[v3RegisterWork])
	renew := mutationV3(v3Refresh, reg, grant, 2)
	a.Equal(renew.v3Tuple, first.single(t, renew, v3Reuse).v3Tuple)
	remove := mutationV3(v3Withdraw, reg, grant, 3)
	a.EqualValues(v3Withdrawn, first.single(t, remove, v3Reuse).kind)
	a.EqualValues(2, r.rates.global.used[v3MutationWork])
	a.EqualValues(2*97, r.rates.global.used[v3OrdinaryBytes])
	a.EqualValues(3*97+87, r.rates.global.used[v3PayloadBytes])
	a.NotNil(r.waiting[other.rid])
	a.Nil(r.waiting[reg.rid])
}

func TestV3OperationBudgetClock(t *testing.T) {
	a := require.New(t)
	r, now := registryV3(t, registryCapsV3())
	p := joinRegistryV3(t, r, now, clientAddrV3)
	c := p.service.ch
	raw := requestWireV3(t, p.client, listenerV3(1))
	now.move(-time.Nanosecond)
	_, err := r.receive(c, c.route, raw)
	a.ErrorIs(err, errV3Clock)
	a.True(r.history.failed)
	now.move(time.Second)
	_, err = r.receive(c, c.route, raw)
	a.ErrorIs(err, errV3Clock)
	a.Zero(c.rx)
	a.Empty(r.waiting)
}
