package broker

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func deliveryPair(t testing.TB, r *registry, clock *testClock) (registryPeer, registryPeer) {
	t.Helper()
	return joinRegistry(t, r, clock, clientAddr), joinRegistry(t, r, clock, otherAddr)
}

func matchPair(t testing.TB, l, d registryPeer, id byte) serviceReplies {
	t.Helper()
	reg := testRegister(uint64(id), roleListen, useReusable)
	reg.rid.value[0] = id
	l.r.discard(l.submit(t, reg).sender)
	reg.role = roleDial
	return d.submit(t, reg)
}

func TestDeliveryBackoff(t *testing.T) {
	a := require.New(t)
	cfg := registryCaps()
	cfg.jitter = 0
	r, now := testRegistry(t, cfg)
	l, d := deliveryPair(t, r, now)
	first := matchPair(t, l, d, 1)
	start := now.Now()
	a.Len(r.retries, 2)
	// The listener got its first copy and ACKed. Lose the dialer's
	// initial notification and then every dialer ACK.
	left := l.read(t, first.waiting, useReusable)
	a.Zero(l.submit(t, testAck(left)))
	a.Len(r.retries, 1)
	var batch [sweepBatch]serviceReply
	var wires [][]byte
	for i, delay := range []time.Duration{
		250 * time.Millisecond, 500 * time.Millisecond, time.Second,
		2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second,
	} {
		at := now.Now().Add(delay)
		now.move(delay - 1)
		n, due, err := r.due(&batch)
		a.NoError(err)
		a.Zero(n)
		a.Equal(at, due)
		now.move(1)
		n, due, err = r.due(&batch)
		a.NoError(err)
		a.Equal(1, n)
		if i == 0 {
			_, err = r.seal(first.sender)
			a.ErrorIs(err, errAssociation)
		}
		retry := batch[0]
		a.Same(d.service.ch, retry.channel)
		a.Equal(first.sender.result, retry.result)
		packet, err := r.seal(retry)
		a.NoError(err)
		for _, old := range wires {
			a.NotEqual(old, packet.wire)
		}
		wires = append(wires, packet.wire)
		opened(t, d.client, packet.wire, operationBytes(t, first.sender.result.body, useReusable))
		a.EqualValues(i+1, d.service.ch.tx.records)
		if i == maxRetries-1 {
			a.Zero(due)
		} else {
			a.True(due.After(at))
		}
	}
	a.Empty(r.retries)
	a.Equal(start.Add(23750*time.Millisecond), now.Now())
	a.Len(r.matches, 1)
	// Explicit lookup stays available within W. It does not arm
	// another sequence of spontaneous deliveries.
	dial := testRegister(1, roleDial, useReusable)
	dial.rid.value[0] = 1
	a.Equal(first.sender.result.body, d.single(t, dial, useReusable))
	a.Empty(r.retries)
	now.move(matchWait - now.Now().Sub(start))
	a.EqualValues(unknown, d.single(t, dial, useReusable).reason)
	a.NoError(r.sweep())
	a.Empty(r.matches)
}

func TestDeliveryJitter(t *testing.T) {
	a := require.New(t)
	for range 1000 {
		var total time.Duration
		for i := range uint8(maxRetries) {
			base := retryDelay(i, 0)
			d := retryDelay(i, 20)
			a.GreaterOrEqual(d, base)
			a.LessOrEqual(d, base+base/5)
			total += d
		}
		a.LessOrEqual(total, 28500*time.Millisecond)
	}
	cfg := registryCaps()
	cfg.jitter = 21
	_, err := newRegistry(newTestClock(), cfg)
	a.ErrorIs(err, errLimit)
}

func TestDeliveryDelayedAndAcknowledged(t *testing.T) {
	a := require.New(t)
	cfg := registryCaps()
	cfg.jitter = 0
	r, now := testRegistry(t, cfg)
	l, d := deliveryPair(t, r, now)
	first := matchPair(t, l, d, 1)
	start := now.Now()
	now.move(20 * time.Second)
	var batch [sweepBatch]serviceReply
	n, due, err := r.due(&batch)
	a.NoError(err)
	a.Equal(2, n)
	a.Equal(now.Now().Add(500*time.Millisecond), due)
	more, _, err := r.due(&batch)
	a.NoError(err)
	a.Zero(more)
	if batch[0].channel != l.service.ch {
		batch[0], batch[1] = batch[1], batch[0]
	}
	// One side ACKs a delayed copy after a retry was queued.
	// Repeating the ACK or losing this queued retry changes no peer.
	ack := testAck(first.waiting.result.body)
	bad := ack
	bad.ref = first.sender.result.body.ref
	_, err = l.request(t, bad)
	a.ErrorIs(err, errAssociation)
	a.Len(r.retries, 2)
	a.Zero(l.submit(t, ack))
	a.Zero(l.submit(t, ack))
	a.Len(r.retries, 1)
	_, err = r.seal(batch[0])
	a.ErrorIs(err, errAssociation)
	a.Equal(first.sender.result.body, d.read(t, batch[1], useReusable))
	now.move(matchWait - now.Now().Sub(start) - 1)
	n, due, err = r.due(&batch)
	a.NoError(err)
	a.Equal(1, n)
	a.Zero(due)
	now.move(1)
	_, err = r.seal(batch[0])
	a.ErrorIs(err, errExpired)
	a.Empty(r.retries)
	a.NoError(r.sweep())
	a.Empty(r.matches)
}

func TestDeliveryQuietService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		cfg := registryCaps()
		cfg.lease.interval = 20 * time.Second
		now := &testClock{source: time.Now}
		r, err := newRegistry(now, cfg)
		a.NoError(err)
		l, d := deliveryPair(t, r, now)
		first := matchPair(t, l, d, 1)
		r.discard(first.sender)
		r.discard(first.waiting)
		spare := testRegister(2, roleListen, useReusable)
		r.discard(l.submit(t, spare).sender)
		a.Equal(3, r.entries.Len())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		// No reader. A full downstream queue must never block cleanup.
		go func() { done <- r.run(ctx, make(chan serviceReply)) }()
		synctest.Wait()
		after := func(elapsed time.Duration, check func()) {
			time.Sleep(elapsed)
			synctest.Wait()
			r.mu.Lock()
			defer r.mu.Unlock()
			check()
		}
		after(20*time.Second, func() {
			a.Empty(r.waiting)
			a.Len(r.matches, 1)
			a.Zero(r.outbound.Len())
		})
		after(10*time.Second, func() {
			a.Empty(r.matches)
			a.Empty(r.retries)
			a.Zero(r.entries.Len())
		})
		after(90*time.Second, func() {
			a.Zero(r.history.count)
			a.Zero(r.history.recent.Len())
			a.Empty(r.byID)
			a.Nil(l.service.ch.keys)
			a.Nil(d.service.ch.keys)
		})
		cancel()
		a.ErrorIs(<-done, context.Canceled)
	})
}

func TestDeliveryWakeAndBacklog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		cfg := registryCaps()
		cfg.jitter = 0
		cfg.channelQueue = 256
		now := &testClock{source: time.Now}
		r, err := newRegistry(now, cfg)
		a.NoError(err)
		l, d := deliveryPair(t, r, now)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		out := make(chan serviceReply, 256)
		a.ErrorIs(r.run(ctx, nil), errLimit)
		go func() { done <- r.run(ctx, out) }()
		synctest.Wait()
		a.ErrorIs(r.run(ctx, out), errClosed)
		time.Sleep(100 * time.Millisecond)
		const count = 100
		for i := 1; i <= count; i++ {
			first := matchPair(t, l, d, byte(i))
			r.discard(first.sender)
			r.discard(first.waiting)
		}
		synctest.Wait()
		time.Sleep(250*time.Millisecond - 1)
		a.Empty(out)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		a.Len(out, 2*count)
		seen := make(map[registrationRef]bool)
		for range 2 * count {
			retry := <-out
			ref := retry.result.body.ref
			a.False(seen[ref])
			seen[ref] = true
			r.discard(retry)
		}
		time.Sleep(500 * time.Millisecond)
		synctest.Wait()
		a.Len(out, 2*count)
		cancel()
		a.ErrorIs(<-done, context.Canceled)
		a.Empty(r.retries)
		a.Empty(r.byID)
		a.Empty(r.matches)
		a.Zero(r.outbound.Len())
		a.Nil(l.service.ch.keys)
		a.Nil(d.service.ch.keys)
		_, err = r.seal(<-out)
		a.ErrorIs(err, errAssociation)
		a.ErrorIs(r.run(t.Context(), out), errClosed)
	})
}

func TestDeliveryDriverFailure(t *testing.T) {
	a := require.New(t)
	cfg := registryCaps()
	cfg.outbound = 4
	r, now := testRegistry(t, cfg)
	l, d := deliveryPair(t, r, now)
	first := matchPair(t, l, d, 1)
	a.ErrorIs(r.run(t.Context(), make(chan serviceReply, 5)), errLimit)
	a.Len(r.retries, 2)
	a.Equal(2, r.outbound.Len())
	// The independent owner must invalidate both scheduled work and
	// outstanding handoffs on an irrecoverable clock failure.
	now.move(-time.Nanosecond)
	a.ErrorIs(r.run(t.Context(), make(chan serviceReply, 1)), errClock)
	a.Empty(r.byID)
	a.Empty(r.matches)
	a.Empty(r.retries)
	a.Zero(r.outbound.Len())
	a.Nil(l.service.ch.keys)
	a.Nil(d.service.ch.keys)
	_, err := r.seal(first.waiting)
	a.ErrorIs(err, errAssociation)
	_, err = r.seal(first.sender)
	a.ErrorIs(err, errAssociation)
}
