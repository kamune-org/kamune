package broker

import (
	"runtime"
	"testing"
	"time"
)

func BenchmarkJournal(b *testing.B) {
	for _, hit := range []bool{false, true} {
		name := "commit"
		if hit {
			name = "cached"
		}
		b.Run(name, func(b *testing.B) {
			at, _, service := pairRecords(b, testLimits())
			now := at.Now()
			h := testHistory(b, historyCaps())
			j := testJournal(b, h, service)
			op := examples()[2].op
			do := func() (operation, error) {
				return refusalFor(op.opTuple, 3), nil
			}
			if _, err := j.apply(now, op, nil, do); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if !hit {
					if len(j.ids) == 65536 {
						b.StopTimer()
						j.retire()
						at, _, service = pairRecords(b, testLimits())
						now = at.Now()
						j = testJournal(b, h, service)
						b.StartTimer()
					}
					op.create++
					op.operation++
				}
				if _, err := j.apply(now, op, nil, do); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func heldHistory() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// Isolate typed request storage, both eviction queues, and operation
// ID maps. No channel key material or network buffers. Use -benchtime=1x.
func BenchmarkHistoryRetention(b *testing.B) {
	for _, tc := range []struct {
		name                 string
		channels, perChannel int
	}{
		{"recent", 256, 1024},
		{"one-channel", 1, 1 << 20},
	} {
		b.Run(tc.name, func(b *testing.B) {
			cfg := historyCaps()
			now := newTestClock().Now()
			op := examples()[2].op
			for b.Loop() {
				before := heldHistory()
				h := testHistory(b, cfg)
				for range tc.channels {
					j := &channelJournal{history: h, ids: make(map[uint64]prior)}
					h.channels[new(channelState)] = j
					for i := range tc.perChannel {
						op.operation = uint64(i + 1)
						op.create = op.operation
						j.record(op, outcome{committed: now, body: refusalFor(op.opTuple, 3), use: op.use})
					}
				}
				total := heldHistory() - before
				recent := h.recent.Len()
				for h.recent.Len() > 0 {
					if err := h.sweep(now.Add(time.Minute)); err != nil {
						b.Fatal(err)
					}
				}
				ids := heldHistory() - before
				b.ReportMetric(float64(total)/1048576, "held-MiB")
				b.ReportMetric(float64(ids)/float64(h.count), "held-B/id")
				b.ReportMetric(float64(total-ids)/float64(recent), "held-B/result")
				b.ReportMetric(float64(recent), "results")
				runtime.KeepAlive(h)
			}
		})
	}
}
