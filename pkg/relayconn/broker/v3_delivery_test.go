package broker

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func deliveryPairV3(t testing.TB, r *v3Registry, clock *clockV3) (registryPeerV3, registryPeerV3) {
	t.Helper()
	return joinRegistryV3(t, r, clock, clientAddrV3), joinRegistryV3(t, r, clock, otherAddrV3)
}

func matchPairV3(t testing.TB, l, d registryPeerV3, id byte) v3Replies {
	t.Helper()
	reg := registerV3(uint64(id), v3Listen, v3Reuse)
	reg.rid.value[0] = id
	l.r.discard(l.submit(t, reg).sender)
	reg.role = v3Dial
	return d.submit(t, reg)
}

func TestV3DeliveryBackoff(t *testing.T) {
	a := require.New(t)
	cfg := registryCapsV3()
	cfg.jitter = 0
	r, now := registryV3(t, cfg)
	l, d := deliveryPairV3(t, r, now)
	first := matchPairV3(t, l, d, 1)
	start := now.Now()
	a.Len(r.retries, 2)
	// The listener got its first copy and ACKed. Lose the dialer's
	// initial notification and then every dialer ACK.
	left := l.read(t, first.waiting, v3Reuse)
	a.Zero(l.submit(t, ackV3(left)))
	a.Len(r.retries, 1)
	var batch [v3SweepBatch]v3Reply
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
			a.ErrorIs(err, errV3Association)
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
		openedV3(t, d.client, packet.wire, operationBytesV3(t, first.sender.result.body, v3Reuse))
		a.EqualValues(i+1, d.service.ch.tx.records)
		if i == v3MaxRetries-1 {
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
	dial := registerV3(1, v3Dial, v3Reuse)
	dial.rid.value[0] = 1
	a.Equal(first.sender.result.body, d.single(t, dial, v3Reuse))
	a.Empty(r.retries)
	now.move(v3MatchWait - now.Now().Sub(start))
	a.EqualValues(v3Unknown, d.single(t, dial, v3Reuse).reason)
	a.NoError(r.sweep())
	a.Empty(r.matches)
}

func TestV3DeliveryJitter(t *testing.T) {
	a := require.New(t)
	for range 1000 {
		var total time.Duration
		for i := range uint8(v3MaxRetries) {
			base := retryDelayV3(i, 0)
			d := retryDelayV3(i, 20)
			a.GreaterOrEqual(d, base)
			a.LessOrEqual(d, base+base/5)
			total += d
		}
		a.LessOrEqual(total, 28500*time.Millisecond)
	}
	cfg := registryCapsV3()
	cfg.jitter = 21
	_, err := newRegistryV3(timeV3(), cfg)
	a.ErrorIs(err, errV3Limit)
}

func TestV3DeliveryDelayedAndAcknowledged(t *testing.T) {
	a := require.New(t)
	cfg := registryCapsV3()
	cfg.jitter = 0
	r, now := registryV3(t, cfg)
	l, d := deliveryPairV3(t, r, now)
	first := matchPairV3(t, l, d, 1)
	start := now.Now()
	now.move(20 * time.Second)
	var batch [v3SweepBatch]v3Reply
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
	ack := ackV3(first.waiting.result.body)
	bad := ack
	bad.ref = first.sender.result.body.ref
	_, err = l.request(t, bad)
	a.ErrorIs(err, errV3Association)
	a.Len(r.retries, 2)
	a.Zero(l.submit(t, ack))
	a.Zero(l.submit(t, ack))
	a.Len(r.retries, 1)
	_, err = r.seal(batch[0])
	a.ErrorIs(err, errV3Association)
	a.Equal(first.sender.result.body, d.read(t, batch[1], v3Reuse))
	now.move(v3MatchWait - now.Now().Sub(start) - 1)
	n, due, err = r.due(&batch)
	a.NoError(err)
	a.Equal(1, n)
	a.Zero(due)
	now.move(1)
	_, err = r.seal(batch[0])
	a.ErrorIs(err, errV3Expired)
	a.Empty(r.retries)
	a.NoError(r.sweep())
	a.Empty(r.matches)
}

func TestV3DeliveryQuietService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		cfg := registryCapsV3()
		cfg.lease.interval = 20 * time.Second
		now := &clockV3{source: time.Now}
		r, err := newRegistryV3(now, cfg)
		a.NoError(err)
		l, d := deliveryPairV3(t, r, now)
		first := matchPairV3(t, l, d, 1)
		r.discard(first.sender)
		r.discard(first.waiting)
		spare := registerV3(2, v3Listen, v3Reuse)
		r.discard(l.submit(t, spare).sender)
		a.Equal(3, r.entries.Len())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		// No reader. A full downstream queue must never block cleanup.
		go func() { done <- r.run(ctx, make(chan v3Reply)) }()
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

func TestV3DeliveryWakeAndBacklog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		cfg := registryCapsV3()
		cfg.jitter = 0
		cfg.channelQueue = 256
		now := &clockV3{source: time.Now}
		r, err := newRegistryV3(now, cfg)
		a.NoError(err)
		l, d := deliveryPairV3(t, r, now)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		out := make(chan v3Reply, 256)
		a.ErrorIs(r.run(ctx, nil), errV3Limit)
		go func() { done <- r.run(ctx, out) }()
		synctest.Wait()
		a.ErrorIs(r.run(ctx, out), errV3Closed)
		time.Sleep(100 * time.Millisecond)
		const count = 100
		for i := 1; i <= count; i++ {
			first := matchPairV3(t, l, d, byte(i))
			r.discard(first.sender)
			r.discard(first.waiting)
		}
		synctest.Wait()
		time.Sleep(250*time.Millisecond - 1)
		a.Empty(out)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		a.Len(out, 2*count)
		seen := make(map[v3Ref]bool)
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
		a.ErrorIs(err, errV3Association)
		a.ErrorIs(r.run(t.Context(), out), errV3Closed)
	})
}

func TestV3DeliveryDriverFailure(t *testing.T) {
	a := require.New(t)
	cfg := registryCapsV3()
	cfg.outbound = 4
	r, now := registryV3(t, cfg)
	l, d := deliveryPairV3(t, r, now)
	first := matchPairV3(t, l, d, 1)
	a.ErrorIs(r.run(t.Context(), make(chan v3Reply, 5)), errV3Limit)
	a.Len(r.retries, 2)
	a.Equal(2, r.outbound.Len())
	// The independent owner must invalidate both scheduled work and
	// outstanding handoffs on an irrecoverable clock failure.
	now.move(-time.Nanosecond)
	a.ErrorIs(r.run(t.Context(), make(chan v3Reply, 1)), errV3Clock)
	a.Empty(r.byID)
	a.Empty(r.matches)
	a.Empty(r.retries)
	a.Zero(r.outbound.Len())
	a.Nil(l.service.ch.keys)
	a.Nil(d.service.ch.keys)
	_, err := r.seal(first.waiting)
	a.ErrorIs(err, errV3Association)
	_, err = r.seal(first.sender)
	a.ErrorIs(err, errV3Association)
}
