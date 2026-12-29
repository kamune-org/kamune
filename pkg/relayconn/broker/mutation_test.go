package broker

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMutationIDs(t *testing.T) {
	a := require.New(t)
	var c operationCounters
	first, err := c.createTuple()
	a.NoError(err)
	a.Equal(opTuple{1, 1, 1}, first)
	second, err := c.createTuple()
	a.NoError(err)
	a.Equal(opTuple{2, 1, 2}, second)
	next, err := c.next(first)
	a.NoError(err)
	a.Equal(opTuple{1, 2, 3}, next)
	c.operation = math.MaxUint64 - 1
	last, err := c.next(second)
	a.NoError(err)
	a.Equal(opTuple{2, 2, math.MaxUint64}, last)
	for _, pair := range []operationCounters{c, {create: math.MaxUint64}} {
		before := pair
		_, err = pair.createTuple()
		a.ErrorIs(err, errExhausted)
		a.Equal(before, pair)
	}
	_, err = c.next(last)
	a.ErrorIs(err, errExhausted)
	c.operation = 42
	last.number = math.MaxUint64
	_, err = c.next(last)
	a.ErrorIs(err, errExhausted)
	a.EqualValues(42, c.operation)
}

func TestMutationLoss(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecords(t, testLimits())
	start := clock.Now()
	reg := testRegister(1, roleListen, useReusable)
	r := timing(t, client.ch, start, reg, time.Time{})
	m := newMutation(r, 0)
	ids := operationCounters{1, 1}
	at := start
	for i := range uint8(maxRetries) {
		at = at.Add(retryDelay(i, 0))
		op, err := m.due(at.Add(-1), &ids)
		a.NoError(err)
		a.Zero(op)
		op, err = m.due(at, &ids)
		a.NoError(err)
		a.Equal(reg, op)
		other := op
		other.rid.value[1]++
		a.ErrorIs(m.sent(at, other, 0), errAssociation)
		a.NoError(m.sent(at, op, 0))
		a.Equal(start, r.sent)
		a.Equal(operationCounters{1, 1}, ids)
	}
	a.Zero(m.retryAt)
	op, err := m.due(at.Add(time.Second), &ids)
	a.NoError(err)
	a.Zero(op)
	a.Equal(start.Add(matchWait), r.wait)
	// A late copy can still arrive while delivery is allowed.
	ack := examples()[3].op
	_, err = m.resolve(at.Add(time.Second), client.ch.id, ack, 0, 0)
	a.NoError(err)
	a.Equal(start.Add(time.Minute), r.lease)
	a.Equal(start.Add(30*time.Second), r.renew)
	_, err = m.resolve(at.Add(time.Second), client.ch.id, ack, 0, 0)
	a.ErrorIs(err, errAssociation)
}

func TestMutationCreationRefusal(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecords(t, testLimits())
	at := clock.Now()
	for reason := byte(1); reason <= unknown; reason++ {
		for _, use := range []byte{useOnce, useReusable} {
			for _, role := range []byte{roleListen, roleDial} {
				reg := testRegister(1, role, use)
				r := timing(t, client.ch, at, reg, time.Time{})
				m := newMutation(r, 0)
				denied := refusalFor(reg.opTuple, reason)
				_, err := m.resolve(at, wireID{}, denied, 0, 0)
				a.ErrorIs(err, errAssociation)
				a.NotZero(m.retryAt)
				d, err := m.resolve(at, client.ch.id, denied, 0, 0)
				a.NoError(err)
				a.Equal(reason, d.reason)
				if use == useReusable && (reason == 3 || reason == 4 || reason == 6 || reason == 7) {
					a.Equal(250*time.Millisecond, d.after)
				} else {
					a.Zero(d.after)
				}
				a.Zero(m.retryAt)
				a.Zero(r.wait)
				_, err = m.due(at.Add(time.Second), &operationCounters{1, 1})
				a.ErrorIs(err, errClosed)
			}
		}
	}
	dial := testRegister(1, roleDial, useOnce)
	m := newMutation(timing(t, client.ch, at, dial, time.Time{}), 0)
	_, err := m.resolve(at, client.ch.id, examples()[4].op, 0, 0)
	a.ErrorIs(err, errOperation)
	a.Zero(m.reg.lease)
	a.NotZero(m.retryAt)
}

func TestMutationDefinitiveRetry(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecords(t, testLimits())
	start := clock.Now()
	ops := examples()
	for _, kind := range []byte{opRefresh, opWithdraw} {
		for _, reason := range []byte{capacity, rateQuota} {
			r := timing(t, client.ch, start, ops[2].op, time.Time{})
			m := newMutation(r, 0)
			ids := operationCounters{1, 1}
			_, err := m.resolve(start, client.ch.id, ops[3].op, 0, 0)
			a.NoError(err)
			at := r.renew
			if kind == opWithdraw {
				a.True(m.cancel(at))
			}
			end := r.lease
			for i := range uint8(refusalRetries + 1) {
				op, err := m.due(at, &ids)
				a.NoError(err)
				a.Equal(kind, op.kind)
				a.Equal(opTuple{1, uint64(2 + i), uint64(2 + i)}, op.opTuple)
				a.Equal(ops[3].op.ref, op.ref)
				a.NoError(m.sent(at, op, 0))
				retry, err := m.due(at.Add(250*time.Millisecond), &ids)
				a.NoError(err)
				a.Equal(op, retry)
				at = at.Add(300 * time.Millisecond)
				a.NoError(m.sent(at, retry, 0))
				refused := refusalFor(op.opTuple, reason)
				d, err := m.resolve(at, client.ch.id, refused, 0, 0)
				a.NoError(err)
				a.Zero(m.retryAt)
				if i == refusalRetries {
					a.Zero(d.after)
					break
				}
				a.Equal(retryDelay(i, 0), d.after)
				a.Equal(end, r.lease)
				_, err = m.resolve(at, client.ch.id, refused, 0, 0)
				a.ErrorIs(err, errAssociation)
				at = at.Add(d.after)
				wait, err := m.due(at.Add(-1), &ids)
				a.NoError(err)
				a.Zero(wait)
			}
			a.Zero(r.lease)
			if kind == opWithdraw {
				a.Zero(r.wait)
			} else {
				a.Equal(end.Add(matchWait), r.wait)
			}
		}
	}
}

func TestMutationCancel(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecords(t, testLimits())
	start := clock.Now()
	ops := examples()
	for _, phase := range []string{"register", "renew", "withdraw", "expired", "reply"} {
		r := timing(t, client.ch, start, ops[0].op, time.Time{})
		m := newMutation(r, 0)
		ids := operationCounters{1, 1}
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
		a.EqualValues(opWithdraw, withdraw.kind)
		a.NoError(m.sent(at, withdraw, 0))
		a.Equal(end, r.lease)
		if phase == "reply" {
			reply := withdraw
			reply.kind = opWithdrawn
			reply.ref.value[0]++
			_, err := m.resolve(at, client.ch.id, reply, 0, 0)
			a.ErrorIs(err, errAssociation)
			reply.ref = withdraw.ref
			_, err = m.resolve(at, client.ch.id, reply, 0, 0)
			a.NoError(err)
		} else {
			_, err = m.due(end, &ids)
			a.ErrorIs(err, errLease)
		}
		a.Zero(r.wait)
		a.Zero(r.lease)
	}
}

func TestMutationTiming(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecords(t, testLimits())
	start := clock.Now()
	ops := examples()
	ack := ops[3].op
	ack.lease = 20
	for _, jitter := range []uint8{0, 10, 20} {
		ids := operationCounters{1, 1}
		r := timing(t, client.ch, start, ops[2].op, time.Time{})
		m := newMutation(r, jitter)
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
		d, err := m.resolve(at, client.ch.id, refusalFor(op.opTuple, rateQuota), jitter, 0)
		a.NoError(err)
		a.Zero(d.after)
		a.Zero(r.lease)
		a.Equal(end.Add(matchWait), r.wait)
	}
}

func TestMutationAtHandoff(t *testing.T) {
	a := require.New(t)
	clock, client, _ := pairRecords(t, testLimits())
	start := clock.Now()
	ops := examples()
	for _, closing := range []bool{true, false} {
		m := newMutation(timing(t, client.ch, start, ops[2].op, time.Time{}), 0)
		_, err := m.resolve(start, client.ch.id, ops[7].op, 0, 0)
		a.ErrorIs(err, errOperation)
		_, err = m.resolve(start, client.ch.id, ops[3].op, 0, 0)
		a.NoError(err)
		at, end := m.reg.renew, m.reg.lease
		if closing {
			a.True(m.cancel(at))
		}
		_, err = m.due(at, &operationCounters{1, math.MaxUint64})
		a.ErrorIs(err, errExhausted)
		op, err := m.due(at, &operationCounters{1, 1})
		a.NoError(err)
		bad := op
		bad.ref.value[0]++
		a.ErrorIs(m.sent(at, bad, 0), errAssociation)
		a.ErrorIs(m.sent(end, op, 0), errLease)
		a.Zero(m.reg.sent)
		_, err = m.resolve(end.Add(matchWait), client.ch.id, ops[3].op, 0, 0)
		a.Error(err)
	}
}
