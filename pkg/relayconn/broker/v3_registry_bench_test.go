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
func BenchmarkV3RegistryCapacity(b *testing.B) {
	for _, mode := range []string{"waiting", "matched"} {
		b.Run(mode, func(b *testing.B) {
			a := require.New(b)
			cfg := registryCapsV3()
			// Fill at a single instant for the retention measurement.
			// Scale shared rates only. Per-channel quotas still apply.
			for _, scope := range []*v3Cost{&cfg.requests.global, &cfg.requests.ip, &cfg.requests.subnet} {
				scope[v3CandidateWork] = uint32(cfg.entries)
				scope[v3RegisterWork] = uint32(cfg.entries)
			}
			n := cfg.entries
			if mode == "matched" {
				n = cfg.matches * 2
				cfg.jitter = 0
			}
			for b.Loop() {
				b.StopTimer()
				r, now := registryV3(b, cfg)
				peers := make([]registryPeerV3, (n+cfg.perChannel-1)/cfg.perChannel)
				for i := range peers {
					ip := netip.AddrFrom4([4]byte{10, 8, byte(i / 8), byte(i%8 + 1)})
					peers[i] = joinRegistryV3(b, r, now, netip.AddrPortFrom(ip, 2001))
				}
				before := heldHistoryV3()
				reg := registerV3(1, v3Listen, v3Reuse)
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
					if reply.sender.result.body.kind == v3Refused {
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
				held := heldHistoryV3() - before
				b.ReportMetric(float64(held)/1048576, "held-MiB")
				b.ReportMetric(float64(held)/float64(n), "held-B/slot")
				b.ReportMetric(float64(n), "slots")
				if mode == "matched" {
					measureDeliveryV3(b, r, now, n)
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
func measureDeliveryV3(b *testing.B, r *v3Registry, now *clockV3, n int) {
	a := require.New(b)
	a.Len(r.retries, n)
	before := heldHistoryV3()
	out := make(chan v3Reply, r.limits.outbound/2)
	for e := r.entries.Front(); e != nil && len(out) < cap(out); e = e.Next() {
		s := e.Value.(*v3Slot)
		reply := v3Reply{channel: s.owner.journal.channel, result: s.notice.result}
		if sent := r.enqueue(reply, now.Now(), true); sent.ticket != nil {
			out <- sent
		}
	}
	a.Len(out, cap(out))
	b.ReportMetric(float64(heldHistoryV3()-before)/1048576, "queued-MiB")
	for len(out) > 0 {
		r.discard(<-out)
	}
	var batch [v3SweepBatch]v3Reply
	var total, slowest time.Duration
	for attempt := range uint8(v3MaxRetries) {
		now.move(retryDelayV3(attempt, 0))
		start := time.Now()
		count := 0
		for {
			got, next, err := r.due(&batch)
			if err != nil {
				b.Fatal(err)
			}
			for i := range got {
				r.discard(batch[i])
				batch[i] = v3Reply{}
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
