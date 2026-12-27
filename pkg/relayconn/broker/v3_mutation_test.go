package broker

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestV3MutationIDs(t *testing.T) {
	a := require.New(t)
	var c v3Counters
	first, err := c.createTuple()
	a.NoError(err)
	a.Equal(v3Tuple{1, 1, 1}, first)
	second, err := c.createTuple()
	a.NoError(err)
	a.Equal(v3Tuple{2, 1, 2}, second)
	next, err := c.next(first)
	a.NoError(err)
	a.Equal(v3Tuple{1, 2, 3}, next)
	c.operation = math.MaxUint64 - 1
	last, err := c.next(second)
	a.NoError(err)
	a.Equal(v3Tuple{2, 2, math.MaxUint64}, last)
	for _, pair := range []v3Counters{c, {create: math.MaxUint64}} {
		before := pair
		_, err = pair.createTuple()
		a.ErrorIs(err, errV3Exhausted)
		a.Equal(before, pair)
	}
	_, err = c.next(last)
	a.ErrorIs(err, errV3Exhausted)
	c.operation = 42
	last.number = math.MaxUint64
	_, err = c.next(last)
	a.ErrorIs(err, errV3Exhausted)
	a.EqualValues(42, c.operation)
}

func TestV3MutationLoss(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecordsV3(t, capsV3())
	start := clock.Now()
	reg := registerV3(1, v3Listen, v3Reuse)
	r := timingV3(t, client.ch, start, reg, time.Time{})
	m := newMutationV3(r, 0)
	ids := v3Counters{1, 1}
	at := start
	for i := range uint8(v3MaxRetries) {
		at = at.Add(retryDelayV3(i, 0))
		op, err := m.due(at.Add(-1), &ids)
		a.NoError(err)
		a.Zero(op)
		op, err = m.due(at, &ids)
		a.NoError(err)
		a.Equal(reg, op)
		other := op
		other.rid.value[1]++
		a.ErrorIs(m.sent(at, other, 0), errV3Association)
		a.NoError(m.sent(at, op, 0))
		a.Equal(start, r.sent)
		a.Equal(v3Counters{1, 1}, ids)
	}
	a.Zero(m.retryAt)
	op, err := m.due(at.Add(time.Second), &ids)
	a.NoError(err)
	a.Zero(op)
	a.Equal(start.Add(v3MatchWait), r.wait)
	// A late copy can still arrive while delivery is allowed.
	ack := examplesV3()[3].op
	_, err = m.resolve(at.Add(time.Second), client.ch.id, ack, 0, 0)
	a.NoError(err)
	a.Equal(start.Add(time.Minute), r.lease)
	a.Equal(start.Add(30*time.Second), r.renew)
	_, err = m.resolve(at.Add(time.Second), client.ch.id, ack, 0, 0)
	a.ErrorIs(err, errV3Association)
}

func TestV3MutationCreationRefusal(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecordsV3(t, capsV3())
	at := clock.Now()
	for reason := byte(1); reason <= v3Unknown; reason++ {
		for _, use := range []byte{v3Once, v3Reuse} {
			for _, role := range []byte{v3Listen, v3Dial} {
				reg := registerV3(1, role, use)
				r := timingV3(t, client.ch, at, reg, time.Time{})
				m := newMutationV3(r, 0)
				denied := refusalV3(reg.v3Tuple, reason)
				_, err := m.resolve(at, v3ID{}, denied, 0, 0)
				a.ErrorIs(err, errV3Association)
				a.NotZero(m.retryAt)
				d, err := m.resolve(at, client.ch.id, denied, 0, 0)
				a.NoError(err)
				a.Equal(reason, d.reason)
				if use == v3Reuse && (reason == 3 || reason == 4 || reason == 6 || reason == 7) {
					a.Equal(250*time.Millisecond, d.after)
				} else {
					a.Zero(d.after)
				}
				a.Zero(m.retryAt)
				a.Zero(r.wait)
				_, err = m.due(at.Add(time.Second), &v3Counters{1, 1})
				a.ErrorIs(err, errV3Closed)
			}
		}
	}
	dial := registerV3(1, v3Dial, v3Once)
	m := newMutationV3(timingV3(t, client.ch, at, dial, time.Time{}), 0)
	_, err := m.resolve(at, client.ch.id, examplesV3()[4].op, 0, 0)
	a.ErrorIs(err, errV3Operation)
	a.Zero(m.reg.lease)
	a.NotZero(m.retryAt)
}

func TestV3MutationDefinitiveRetry(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecordsV3(t, capsV3())
	start := clock.Now()
	ops := examplesV3()
	for _, kind := range []byte{v3Refresh, v3Withdraw} {
		for _, reason := range []byte{v3Capacity, v3Quota} {
			r := timingV3(t, client.ch, start, ops[2].op, time.Time{})
			m := newMutationV3(r, 0)
			ids := v3Counters{1, 1}
			_, err := m.resolve(start, client.ch.id, ops[3].op, 0, 0)
			a.NoError(err)
			at := r.renew
			if kind == v3Withdraw {
				a.True(m.cancel(at))
			}
			end := r.lease
			for i := range uint8(v3RefusalRetries + 1) {
				op, err := m.due(at, &ids)
				a.NoError(err)
				a.Equal(kind, op.kind)
				a.Equal(v3Tuple{1, uint64(2 + i), uint64(2 + i)}, op.v3Tuple)
				a.Equal(ops[3].op.ref, op.ref)
				a.NoError(m.sent(at, op, 0))
				retry, err := m.due(at.Add(250*time.Millisecond), &ids)
				a.NoError(err)
				a.Equal(op, retry)
				at = at.Add(300 * time.Millisecond)
				a.NoError(m.sent(at, retry, 0))
				refused := refusalV3(op.v3Tuple, reason)
				d, err := m.resolve(at, client.ch.id, refused, 0, 0)
				a.NoError(err)
				a.Zero(m.retryAt)
				if i == v3RefusalRetries {
					a.Zero(d.after)
					break
				}
				a.Equal(retryDelayV3(i, 0), d.after)
				a.Equal(end, r.lease)
				_, err = m.resolve(at, client.ch.id, refused, 0, 0)
				a.ErrorIs(err, errV3Association)
				at = at.Add(d.after)
				wait, err := m.due(at.Add(-1), &ids)
				a.NoError(err)
				a.Zero(wait)
			}
			a.Zero(r.lease)
			if kind == v3Withdraw {
				a.Zero(r.wait)
			} else {
				a.Equal(end.Add(v3MatchWait), r.wait)
			}
		}
	}
}

func TestV3MutationCancel(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecordsV3(t, capsV3())
	start := clock.Now()
	ops := examplesV3()
	for _, phase := range []string{"register", "renew", "withdraw", "expired", "reply"} {
		r := timingV3(t, client.ch, start, ops[0].op, time.Time{})
		m := newMutationV3(r, 0)
		ids := v3Counters{1, 1}
		if phase == "register" {
			a.False(m.cancel(start))
			a.Zero(r.wait)
			continue
		}
		_, err := m.resolve(start, client.ch.id, ops[4].op, 0, 0)
		a.NoError(err)
		at := r.renew
		end := r.lease
		if phase == "renew" {
			op, err := m.due(at, &ids)
			a.NoError(err)
			a.NoError(m.sent(at, op, 0))
			a.False(m.cancel(at))
			a.Zero(r.wait)
			continue
		}
		if phase == "expired" {
			a.False(m.cancel(end))
			a.Zero(r.wait)
			continue
		}
		a.True(m.cancel(at))
		a.False(m.cancel(at))
		withdraw, err := m.due(at, &ids)
		a.NoError(err)
		a.EqualValues(v3Withdraw, withdraw.kind)
		a.NoError(m.sent(at, withdraw, 0))
		a.Equal(end, r.lease)
		if phase == "reply" {
			reply := withdraw
			reply.kind = v3Withdrawn
			reply.ref.value[0]++
			_, err := m.resolve(at, client.ch.id, reply, 0, 0)
			a.ErrorIs(err, errV3Association)
			reply.ref = withdraw.ref
			_, err = m.resolve(at, client.ch.id, reply, 0, 0)
			a.NoError(err)
		} else {
			_, err = m.due(end, &ids)
			a.ErrorIs(err, errV3Lease)
		}
		a.Zero(r.wait)
		a.Zero(r.lease)
	}
}

func TestV3MutationTiming(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecordsV3(t, capsV3())
	start := clock.Now()
	ops := examplesV3()
	ack := ops[3].op
	ack.lease = 20
	for _, jitter := range []uint8{0, 10, 20} {
		ids := v3Counters{1, 1}
		r := timingV3(t, client.ch, start, ops[2].op, time.Time{})
		m := newMutationV3(r, jitter)
		a.GreaterOrEqual(m.retryAt.Sub(start), 250*time.Millisecond)
		a.LessOrEqual(m.retryAt.Sub(start), 300*time.Millisecond)
		at := start.Add(12 * time.Second)
		_, err := m.resolve(at, client.ch.id, ack, jitter, jitter/2)
		a.NoError(err)
		a.Equal(start.Add(10*time.Second-10*time.Second*time.Duration(jitter/2)/100), r.renew)
		op, err := m.due(at, &ids)
		a.NoError(err)
		a.Equal(ops[5].op, op)
		a.NoError(m.sent(at, op, jitter))
		a.GreaterOrEqual(m.retryAt.Sub(at), 250*time.Millisecond)
		a.LessOrEqual(m.retryAt.Sub(at), 300*time.Millisecond)
		// A transient refusal exactly one base interval before lease
		// expiry cannot fit even the earliest eligible new mutation.
		end := r.lease
		at = end.Add(-250 * time.Millisecond)
		d, err := m.resolve(at, client.ch.id, refusalV3(op.v3Tuple, v3Quota), jitter, 0)
		a.NoError(err)
		a.Zero(d.after)
		a.Zero(r.lease)
		a.Equal(end.Add(v3MatchWait), r.wait)
	}
}

func TestV3MutationAtHandoff(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecordsV3(t, capsV3())
	start := clock.Now()
	ops := examplesV3()
	for _, closing := range []bool{true, false} {
		m := newMutationV3(timingV3(t, client.ch, start, ops[2].op, time.Time{}), 0)
		_, err := m.resolve(start, client.ch.id, ops[7].op, 0, 0)
		a.ErrorIs(err, errV3Operation)
		_, err = m.resolve(start, client.ch.id, ops[3].op, 0, 0)
		a.NoError(err)
		at, end := m.reg.renew, m.reg.lease
		if closing {
			a.True(m.cancel(at))
		}
		_, err = m.due(at, &v3Counters{1, math.MaxUint64})
		a.ErrorIs(err, errV3Exhausted)
		op, err := m.due(at, &v3Counters{1, 1})
		a.NoError(err)
		bad := op
		bad.ref.value[0]++
		a.ErrorIs(m.sent(at, bad, 0), errV3Association)
		a.ErrorIs(m.sent(end, op, 0), errV3Lease)
		a.Zero(m.reg.sent)
		_, err = m.resolve(end.Add(v3MatchWait), client.ch.id, ops[3].op, 0, 0)
		a.Error(err)
	}
}
