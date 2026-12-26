package peer

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/box/pb"
	"github.com/kamune-org/kamune/internal/peercred"
)

// Compare RFC007's sender policies for the same signed inputs. Only the
// benchmark can request the smallest bucket. No application or feature
// dispatch is included. Count the tag but exclude all carrier overhead.
func benchmarkPlain(key peercred.Key, d *direction, route pb.Route, data []byte, smallest bool) ([]byte, error) {
	if !smallest {
		return d.prepare(key, route, data, time.Now())
	}
	var id [16]byte
	rand.Read(id[:])
	meta, err := encodeMetadata(id, time.Now(), d.count+1, route)
	if err != nil {
		return nil, err
	}
	sig, err := key.SignFrame(meta, data)
	if err != nil {
		return nil, err
	}
	return marshalPadded(&pb.SignedTransport{Metadata: meta, Data: data, Signature: sig}, 0)
}

func BenchmarkRecordPadding(b *testing.B) {
	for _, transport := range []struct {
		name    string
		connect func(testing.TB) (carrier, func() carrier)
	}{
		{"TCP", tcpStreams}, {"KCP", kcpStreams}, {"relay-Message", relayMessages},
	} {
		for _, tc := range []struct {
			name  string
			route pb.Route
			size  int
		}{
			{"chat", chat, 80}, {"ping", ping, 8}, {"chunk", sessionData, 32768},
		} {
			for _, policy := range []string{"baseline", "smallest"} {
				b.Run(transport.name+"/"+tc.name+"/"+policy, func(b *testing.B) {
					from, accept := transport.connect(b)
					// Warm up the stream and cause KCP path acceptance.
					if _, err := from.writeFrame(make([]byte, clientSize)); err != nil {
						b.Fatal(err)
					}
					to := accept()
					if _, err := to.readFrame(func(n int) bool { return n == clientSize }); err != nil {
						b.Fatal(err)
					}
					sender, receiver := newDirections(b)
					key := freshKey(b)
					id := key.Identity()
					payload := make([]byte, tc.size)
					rand.Read(payload)
					var total uint64
					var largest int
					b.ReportAllocs()
					for b.Loop() {
						if tc.route == ping {
							rand.Read(payload)
						}
						plain, err := benchmarkPlain(key, sender, tc.route, payload, policy == "smallest")
						if err != nil {
							b.Fatal(err)
						}
						wire, err := sender.seal(plain)
						clear(plain)
						if err != nil {
							b.Fatal(err)
						}
						if _, err = from.writeFrame(wire); err != nil {
							b.Fatal(err)
						}
						raw, err := to.readFrame(recordLength)
						if err != nil {
							b.Fatal(err)
						}
						if _, err = receiver.open(id, raw, false); err != nil {
							b.Fatal(err)
						}
						total += uint64(len(raw))
						largest = max(largest, len(raw))
					}
					b.ReportMetric(float64(total)/float64(b.N), "record-B/op")
					b.ReportMetric(float64(largest), "max-record-B")
				})
			}
		}
	}
}
