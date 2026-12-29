package broker

import (
	"encoding/binary"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Include real hybrid channel preparation in the fixture. Measure
// steady retained state separately from the setup and cleanup drivers.
// Run with -benchtime=1x. The simulated service clock does not advance
// during the fill. This excludes socket traffic and timer contention.
func BenchmarkRegistryCapacity(b *testing.B) {
	for _, mode := range []string{"waiting", "matched"} {
		b.Run(mode, func(b *testing.B) {
			a := require.New(b)
			cfg := registryCaps()
			// Fill at a single instant for the retention measurement.
			// Scale shared rates only. Per-channel quotas still apply.
			for _, scope := range []*setupCost{&cfg.requests.global, &cfg.requests.ip, &cfg.requests.subnet} {
				scope[candidateWork] = uint32(cfg.entries)
				scope[registerWork] = uint32(cfg.entries)
			}
			n := cfg.entries
			if mode == "matched" {
				n = cfg.matches * 2
				cfg.jitter = 0
			}
			for b.Loop() {
				b.StopTimer()
				r, now := testRegistry(b, cfg)
				peers := make([]registryPeer, (n+cfg.perChannel-1)/cfg.perChannel)
				for i := range peers {
					ip := netip.AddrFrom4([4]byte{10, 8, byte(i / 8), byte(i%8 + 1)})
					peers[i] = joinRegistry(b, r, now, netip.AddrPortFrom(ip, 2001))
				}
				before := heldHistory()
				reg := testRegister(1, roleListen, useReusable)
				b.StartTimer()
				for i := range n {
					idx := i / cfg.perChannel
					rid := i + 1
					if mode == "matched" {
						idx = (i/(2*cfg.perChannel))*2 + i%2
						rid = i/2 + 1
						reg.role = byte(i%2 + 1)
					}
					reg.create = uint64((rid-1)%cfg.perChannel + 1)
					reg.operation = reg.create
					binary.BigEndian.PutUint64(reg.rid.value[:8], uint64(rid))
					reply := peers[idx].submit(b, reg)
					r.discard(reply.sender)
					r.discard(reply.waiting)
					if reply.sender.result.body.kind == opRefused {
						b.Fatal("unexpected capacity refusal")
					}
				}
				b.StopTimer()
				a.Equal(n, r.entries.Len())
				if mode == "matched" {
					a.Len(r.matches, cfg.matches)
					a.Empty(r.waiting)
				} else {
					a.Len(r.waiting, n)
				}
				held := heldHistory() - before
				b.ReportMetric(float64(held)/1048576, "held-MiB")
				b.ReportMetric(float64(held)/float64(n), "held-B/slot")
				b.ReportMetric(float64(n), "slots")
				if mode == "matched" {
					measureDelivery(b, r, now, n)
				}
				now.move(time.Minute)
				start := time.Now()
				for r.entries.Len() != 0 || r.history.recent.Len() != 0 {
					a.NoError(r.sweep())
				}
				b.ReportMetric(float64(time.Since(start).Microseconds())/1000, "sweep-ms")
				a.Empty(r.refs)
				a.Empty(r.networks)
				a.Empty(r.ips)
				a.Empty(r.matches)
				runtime.KeepAlive(peers)
				b.StartTimer()
			}
		})
	}
}

// Saturate both the internal handoff tickets and a downstream queue.
// Then time seven simultaneous full-heap rounds, dropping each retry
// immediately. The controlled service clock advances between rounds.
func measureDelivery(b *testing.B, r *registry, now *testClock, n int) {
	a := require.New(b)
	a.Len(r.retries, n)
	before := heldHistory()
	out := make(chan serviceReply, r.limits.outbound/2)
	for e := r.entries.Front(); e != nil && len(out) < cap(out); e = e.Next() {
		s := e.Value.(*registrationSlot)
		reply := serviceReply{channel: s.owner.journal.channel, result: s.notice.result}
		if sent := r.enqueue(reply, now.Now(), true); sent.ticket != nil {
			out <- sent
		}
	}
	a.Len(out, cap(out))
	b.ReportMetric(float64(heldHistory()-before)/1048576, "queued-MiB")
	for len(out) > 0 {
		r.discard(<-out)
	}
	var batch [sweepBatch]serviceReply
	var total, slowest time.Duration
	for attempt := range uint8(maxRetries) {
		now.move(retryDelay(attempt, 0))
		start := time.Now()
		count := 0
		for {
			got, next, err := r.due(&batch)
			if err != nil {
				b.Fatal(err)
			}
			for i := range got {
				r.discard(batch[i])
				batch[i] = serviceReply{}
			}
			count += got
			if next.IsZero() || next.After(now.Now()) {
				break
			}
		}
		elapsed := time.Since(start)
		total += elapsed
		slowest = max(slowest, elapsed)
		a.Equal(n, count)
	}
	a.Empty(r.retries)
	a.Zero(r.outbound.Len())
	b.ReportMetric(float64(total.Microseconds())/1000, "all-retries-ms")
	b.ReportMetric(float64(slowest.Microseconds())/1000, "slowest-round-ms")
}
