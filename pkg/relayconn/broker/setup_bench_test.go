package broker

import (
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Let the synthetic endpoint go after each exchange. No per-attempt
// testing cleanup closure or client key belongs in the service sample.
func fillSetup(
	b *testing.B, s *setupService, index int, mode string,
) {
	addr := source(index*256 + 1)
	clientRoute := wireRoute{local: addr, remote: s.local, socket: 1}
	serviceRoute := wireRoute{local: s.local, remote: addr, socket: s.socket}
	res := setupReservation{clock: s.registry.clock, route: clientRoute, limits: testLimits(), budget: setupBudget}
	auth := setupApproval{pin: s.signer.Identity(), route: clientRoute}
	client, probe, err := begin(res, auth)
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
		hello.wire[0][clientOffset]++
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
	response, err := deliver(b, client, proof)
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
func BenchmarkSetupCapacity(b *testing.B) {
	for _, tc := range []struct {
		mode      string
		counts    budgetCounts
		perSecond int
	}{
		{"pending", budgetCounts{1024, 1024, 1024}, 256},
		{"live", budgetCounts{0, 4096, 4096}, 256},
		{"retained", budgetCounts{0, 0, 65536}, 1024},
	} {
		b.Run(tc.mode, func(b *testing.B) {
			a := require.New(b)
			for b.Loop() {
				b.StopTimer()
				now := newTestClock()
				s := service(b, now, setupCaps())
				before := heldHistory()
				n := tc.counts.retained
				b.StartTimer()
				for i := range n {
					if i > 0 && i%tc.perSecond == 0 {
						now.move(time.Second)
					}
					fillSetup(b, s, i, tc.mode)
				}
				b.StopTimer()
				a.NoError(s.sweep())
				a.Equal(tc.counts, s.quota.total)
				a.Len(s.entries, n)
				held := heldHistory() - before
				b.ReportMetric(float64(held)/1048576, "held-MiB")
				b.ReportMetric(float64(held)/float64(n), "held-B/attempt")
				b.ReportMetric(float64(n), "attempts")
				now.move(hold)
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
