package broker

import (
	"runtime"
	"testing"
	"time"
)

func BenchmarkV3Journal(b *testing.B) {
	for _, hit := range []bool{false, true} {
		name := "commit"
		if hit {
			name = "cached"
		}
		b.Run(name, func(b *testing.B) {
			at, _, service := pairRecordsV3(b, capsV3())
			now := at.Now()
			h := historyV3(b, historyCapsV3())
			j := journalV3(b, h, service)
			op := examplesV3()[2].op
			do := func() (v3Operation, error) {
				return refusalV3(op.v3Tuple, 3), nil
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
						at, _, service = pairRecordsV3(b, capsV3())
						now = at.Now()
						j = journalV3(b, h, service)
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

func heldHistoryV3() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// Isolate typed request storage, both eviction queues, and operation
// ID maps. No channel key material or network buffers. Use -benchtime=1x.
func BenchmarkV3HistoryRetention(b *testing.B) {
	for _, tc := range []struct {
		name                 string
		channels, perChannel int
	}{
		{"recent", 256, 1024},
		{"one-channel", 1, 1 << 20},
	} {
		b.Run(tc.name, func(b *testing.B) {
			cfg := historyCapsV3()
			now := timeV3().Now()
			op := examplesV3()[2].op
			for b.Loop() {
				before := heldHistoryV3()
				h := historyV3(b, cfg)
				for range tc.channels {
					j := &v3Journal{history: h, ids: make(map[uint64]v3Prior)}
					h.channels[new(v3Channel)] = j
					for i := range tc.perChannel {
						op.operation = uint64(i + 1)
						op.create = op.operation
						j.record(op, v3Outcome{committed: now, body: refusalV3(op.v3Tuple, 3), use: op.use})
					}
				}
				total := heldHistoryV3() - before
				recent := h.recent.Len()
				for h.recent.Len() > 0 {
					if err := h.sweep(now.Add(time.Minute)); err != nil {
						b.Fatal(err)
					}
				}
				ids := heldHistoryV3() - before
				b.ReportMetric(float64(total)/1048576, "held-MiB")
				b.ReportMetric(float64(ids)/float64(h.count), "held-B/id")
				b.ReportMetric(float64(total-ids)/float64(recent), "held-B/result")
				b.ReportMetric(float64(recent), "results")
				runtime.KeepAlive(h)
			}
		})
	}
}
