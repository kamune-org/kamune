package broker

import (
	"encoding/binary"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Keep both endpoints' record processing in the timed workload. Do
// not keep transient packets or rely on an unprotected operation API.
func exerciseOperationV3(
	p registryPeerV3, op v3Operation,
) (v3Operation, error) {
	body, err := op.encode(v3C2S, v3Reuse)
	if err != nil {
		return v3Operation{}, err
	}
	wire, err := p.client.seal(p.client.ch.route, body)
	clear(body)
	if err != nil {
		return v3Operation{}, err
	}
	replies, err := p.r.ingest(nil, p.service.ch.route, wire)
	if err != nil {
		return v3Operation{}, err
	}
	packet, err := p.r.seal(replies.sender)
	if err != nil {
		return v3Operation{}, err
	}
	raw, err := p.client.open(p.client.ch.route, packet.wire)
	if err != nil {
		return v3Operation{}, err
	}
	defer clear(raw)
	return decodeOperationV3(raw, v3S2C, v3Reuse)
}

// Stagger 400 channels over 30 seconds. Each channel holds 250
// registrations and renews every 30 seconds with zero jitter. Drive
// traffic up to the first shared history rejection with all default
// admission limits in force. Run with -benchtime=1x.
func BenchmarkV3SustainedRegistry(b *testing.B) {
	const channels, perChannel = 400, 250
	a := require.New(b)
	for b.Loop() {
		b.StopTimer()
		cfg := registryCapsV3()
		r, now := registryV3(b, cfg)
		peers := make([]registryPeerV3, channels)
		refs := make([][perChannel]v3Ref, channels)
		for i := range peers {
			peers[i] = joinRegistryV3(b, r, now, sourceV3(i*256+1))
		}
		base := registerV3(1, v3Listen, v3Reuse)
		start := now.Now()
		before := heldHistoryV3()
		var last registryPeerV3
		var previous, grant v3Operation
		b.StartTimer()
	fill:
		for second := 0; second < int(capsV3().age); second++ {
			if second > 0 {
				now.move(time.Second)
			}
			round := second / 30
			for i := second % 30; i < channels; i += 30 {
				p := peers[i]
				for j := range perChannel {
					op := base
					if round == 0 {
						binary.BigEndian.PutUint64(op.rid.value[:8], uint64(i*perChannel+j+1))
					} else {
						op = v3Operation{kind: v3Refresh, ref: refs[i][j]}
					}
					op.v3Tuple = v3Tuple{uint64(j + 1), uint64(round + 1), uint64(round*perChannel + j + 1)}
					result, err := exerciseOperationV3(p, op)
					if errors.Is(err, errV3Limit) && r.history.count == cfg.history.ids {
						break fill
					}
					if err != nil || result.kind != v3Registered || result.v3Tuple != op.v3Tuple {
						b.Fatalf("registration interrupted at second %d: %v", second, err)
					}
					refs[i][j] = result.ref
					last, previous, grant = p, op, result
				}
			}
		}
		b.StopTimer()
		a.Equal(cfg.history.ids, r.history.count)
		a.Len(r.waiting, channels*perChannel)
		// Capacity did not forget the latest committed mutation.
		recovered, err := exerciseOperationV3(last, previous)
		a.NoError(err)
		a.Equal(grant, recovered)
		a.Equal(cfg.history.ids, r.history.count)
		held := heldHistoryV3() - before
		b.ReportMetric(float64(held)/1048576, "held-MiB")
		b.ReportMetric(float64(r.history.count), "operations")
		b.ReportMetric(now.Now().Sub(start).Seconds(), "first-limit-s")
		runtime.KeepAlive(peers)
		runtime.KeepAlive(refs)
		runtime.KeepAlive(r)
		b.StartTimer()
	}
}
