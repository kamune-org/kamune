package peer

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/admit"
)

// Keep the real limiter allocations. Disable rate charges so the
// synthetic peers can exercise stage and aggregate capacity in isolation.
func measurementPool() *admission {
	b := initialBudgets()
	b.hostRate, b.networkRate, b.totalRate = admit.Rate{}, admit.Rate{}, admit.Rate{}
	return newAdmission(b)
}

func BenchmarkPeerAdmission(b *testing.B) {
	for name, connect := range map[string]func(testing.TB) (carrier, func() carrier){
		"TCP": tcpStreams, "KCP": kcpStreams, "relay-Message": relayMessages,
	} {
		for _, count := range []int{1, 8} {
			b.Run(fmt.Sprintf("%s/%d", name, count), func(b *testing.B) {
				pool := measurementPool()
				defer pool.shutdown()
				legs := make([]testLeg, count)
				for i := range legs {
					legs[i] = warmLeg(b, connect)
				}
				done := make(chan sample, count)
				var queued, hello, elapsed, slowest time.Duration
				var completed int
				b.SetBytes(int64(count * 13759))
				b.ReportAllocs()
				for b.Loop() {
					for _, leg := range legs {
						go func() {
							done <- leg.exchange(b.Context(), pool, request{mode: wantNew}, decision{outcome: newSession})
						}()
					}
					for range count {
						result := <-done
						if result.err != nil {
							b.Fatal(result.err)
						}
						queued += result.queue
						hello += result.hello
						elapsed += result.elapsed
						slowest = max(slowest, result.elapsed)
						completed++
					}
				}
				checkDrained(b, pool)
				n := float64(completed)
				b.ReportMetric(float64(queued)/n, "admit-ns")
				b.ReportMetric(float64(hello)/n, "hello-ns")
				b.ReportMetric(float64(elapsed)/n, "complete-ns")
				b.ReportMetric(float64(slowest), "max-ns")
				b.ReportMetric(n, "completed")
			})
		}
	}
}

type memorySample struct {
	heap, stack int64
}

func sampleHold() memorySample {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return memorySample{int64(stats.HeapAlloc), int64(stats.StackInuse)}
}

// Keep real listener drivers blocked at the three admission boundaries.
// No channel stores a proof or session secret on behalf of the listener.
// The heap and stack readings include test-side clients and Go runtime
// bookkeeping. They are held-set samples, not a per-connection RSS bound.
func holdAdmission(t testing.TB, pool *admission) memorySample {
	t.Helper()
	a := require.New(t)
	defer pool.shutdown()
	local, remote := freshKey(t), freshKey(t)
	client, server := testPolicy(local, remote.Identity()), testPolicy(remote, local.Identity())
	entered := make(chan struct{}, 1)
	server.verify = func(ctx context.Context, q comparison) error {
		if q.candidate != local.Identity() {
			return ErrVerification
		}
		entered <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	done := make(chan error, pool.cap.wait+pool.cap.hello+pool.cap.auth)
	begin := func() carrier {
		from, to := relayMessages(t)
		s, err := pool.enter(t.Context(), incoming{wire: to(), policy: server, start: time.Now()})
		a.NoError(err)
		go func() {
			v, err := s.accept()
			if v != nil {
				v.h.discard()
			}
			_ = s.release(false)
			done <- err
		}()
		return from
	}
	for i := range pool.cap.auth + pool.cap.hello {
		w := begin()
		c, first, err := client.start(t.Context())
		a.NoError(err)
		a.NoError(writeFrame(w, first))
		v, err := authenticateServer(w, c)
		a.NoError(err)
		if i < pool.cap.auth {
			wire, err := v.initiate(request{mode: wantNew})
			a.NoError(err)
			a.NoError(writeFrame(w, wire))
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("early driver exit: %v", err)
			}
		}
		v.h.discard()
	}
	for range pool.cap.wait {
		begin()
	}
	pool.mu.Lock()
	wait, hello, auth, total := len(pool.waiting), len(pool.hello), pool.auth, len(pool.active)
	pool.mu.Unlock()
	a.Equal(pool.cap.wait, wait)
	a.Equal(pool.cap.hello, hello)
	a.Equal(pool.cap.auth, auth)
	a.Equal(wait+hello+auth, total)
	a.Len(pool.workers, hello)
	_, extra := relayMessages(t)
	_, err := pool.enter(t.Context(), incoming{start: time.Now(), wire: extra(), policy: server})
	a.ErrorIs(err, ErrAdmission)
	held := sampleHold()
	pool.shutdown()
	for range total {
		err := <-done
		a.Error(err)
		a.False(errors.Is(err, context.DeadlineExceeded))
	}
	checkDrained(t, pool)
	return held
}

func TestAdmissionSaturation(t *testing.T) {
	holdAdmission(t, newAdmission(budgets{wait: 3, hello: 3, auth: 3, source: 1}))
}

// Use -benchtime=1x for a single held capacity measurement.
func BenchmarkAdmissionHeld(b *testing.B) {
	var maxHeap, maxStack int64
	for b.Loop() {
		base := sampleHold()
		held := holdAdmission(b, measurementPool())
		maxHeap = max(maxHeap, held.heap-base.heap)
		maxStack = max(maxStack, held.stack-base.stack)
	}
	b.ReportMetric(float64(maxHeap), "held-heap-B")
	b.ReportMetric(float64(maxStack), "held-stack-B")
}
