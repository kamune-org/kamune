package broker

import (
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Let the synthetic endpoint go after each exchange. No per-attempt
// testing cleanup closure or client key belongs in the service sample.
func fillSetupV3(
	b *testing.B, s *v3SetupService, index int, mode string,
) {
	addr := sourceV3(index*256 + 1)
	clientRoute := v3Route{local: addr, remote: s.local, socket: 1}
	serviceRoute := v3Route{local: s.local, remote: addr, socket: s.socket}
	res := v3Reservation{clock: s.registry.clock, route: clientRoute, limits: capsV3(), budget: v3SetupBudget}
	auth := v3Approval{pin: s.signer.Identity(), route: clientRoute}
	client, probe, err := beginV3(res, auth)
	if err != nil {
		b.Fatal(err)
	}
	defer client.close()
	cookie, err := s.receive(serviceRoute, probe[0])
	if err != nil {
		b.Fatal(err)
	}
	hello, err := client.feed(clientRoute, cookie[0])
	if err != nil {
		b.Fatal(err)
	}
	if _, err = s.receive(serviceRoute, hello.wire[0]); err != nil {
		b.Fatal(err)
	}
	if mode == "retained" {
		// Fully validated first piece followed by a conflict leaves
		// only the early retirement and identifier reservations.
		hello.wire[0][v3COffset]++
		_, err = s.receive(serviceRoute, hello.wire[0])
		if err == nil {
			b.Fatal("conflict accepted")
		}
		return
	}
	proof, err := s.receive(serviceRoute, hello.wire[1])
	if err != nil {
		b.Fatal(err)
	}
	if mode == "pending" {
		return
	}
	response, err := deliverV3(b, client, proof)
	if err != nil {
		b.Fatal(err)
	}
	ready, err := s.receive(serviceRoute, response.wire[0])
	if err != nil {
		b.Fatal(err)
	}
	if _, err = client.feed(clientRoute, ready[0]); err != nil {
		b.Fatal(err)
	}
}

// Use -benchtime=1x. Keep the fixed rate tables and signing identity
// in the baseline. Include both endpoints' work in the timed fill,
// then measure only the retained service and one independent sweep.
func BenchmarkV3SetupCapacity(b *testing.B) {
	for _, tc := range []struct {
		mode      string
		counts    v3Counts
		perSecond int
	}{
		{"pending", v3Counts{1024, 1024, 1024}, 256},
		{"live", v3Counts{0, 4096, 4096}, 256},
		{"retained", v3Counts{0, 0, 65536}, 1024},
	} {
		b.Run(tc.mode, func(b *testing.B) {
			a := require.New(b)
			for b.Loop() {
				b.StopTimer()
				now := timeV3()
				s := serviceV3(b, now, setupCapsV3())
				before := heldHistoryV3()
				n := tc.counts.retained
				b.StartTimer()
				for i := range n {
					if i > 0 && i%tc.perSecond == 0 {
						now.move(time.Second)
					}
					fillSetupV3(b, s, i, tc.mode)
				}
				b.StopTimer()
				a.NoError(s.sweep())
				a.Equal(tc.counts, s.quota.total)
				a.Len(s.entries, n)
				held := heldHistoryV3() - before
				b.ReportMetric(float64(held)/1048576, "held-MiB")
				b.ReportMetric(float64(held)/float64(n), "held-B/attempt")
				b.ReportMetric(float64(n), "attempts")
				now.move(v3Hold)
				at := time.Now()
				a.NoError(s.sweep())
				b.ReportMetric(float64(time.Since(at).Microseconds())/1000, "sweep-ms")
				a.Zero(s.quota.total)
				a.Empty(s.reserved)
				a.Empty(s.entries)
				a.Empty(s.registry.byID)
				runtime.KeepAlive(s)
				b.StartTimer()
			}
		})
	}
}
