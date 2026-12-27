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
// during the fill. A busy socket and scheduler must be measured later.
func BenchmarkV3RegistryCapacity(b *testing.B) {
	for _, mode := range []string{"waiting", "matched"} {
		b.Run(mode, func(b *testing.B) {
			a := require.New(b)
			cfg := registryCapsV3()
			n := cfg.entries
			if mode == "matched" {
				n = cfg.matches * 2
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
