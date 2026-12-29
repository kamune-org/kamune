package broker

import (
	"encoding/binary"
	"errors"
	"net/netip"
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

// Exercise the shipping profile over a full channel lifetime. Two
// channels share each external IP. Stagger refreshes at a faster rate
// than the shortest configured lease requires. Run with -benchtime=1x.
func BenchmarkV3ServiceRenewals(b *testing.B) {
	_, cfg, limits := serviceCapsV3()
	cfg.lease.interval = 20 * time.Second
	for b.Loop() {
		b.StopTimer()
		r, now := registryV3(b, cfg)
		peers := make([]registryPeerV3, cfg.channels)
		refs := make([]v3Ref, cfg.entries)
		for i := range peers {
			ip := sourceV3((i/2)*256 + 1).Addr()
			peers[i] = joinRegistryV3(b, r, now, netip.AddrPortFrom(ip, uint16(4500+i%2)))
			peers[i].client.ch.limits = limits
			peers[i].service.ch.limits = limits
		}
		base := registerV3(1, v3Listen, v3Reuse)
		before := heldHistoryV3()
		b.StartTimer()
		for second := 0; second < int(limits.age); second++ {
			round := second / 8
			for i := second % 8; i < len(peers); i += 8 {
				for j := range cfg.perChannel {
					k := i*cfg.perChannel + j
					op := base
					if round == 0 {
						binary.BigEndian.PutUint64(op.rid.value[:8], uint64(k+1))
					} else {
						op = v3Operation{kind: v3Refresh, ref: refs[k]}
					}
					op.v3Tuple = v3Tuple{uint64(j + 1), uint64(round + 1), uint64(round*cfg.perChannel + j + 1)}
					result, err := exerciseOperationV3(peers[i], op)
					if err != nil || result.kind != v3Registered || result.v3Tuple != op.v3Tuple {
						b.Fatalf("channel %d slot %d at second %d: %v, kind %d", i, j, second, err, result.kind)
					}
					refs[k] = result.ref
				}
			}
			now.move(time.Second)
		}
		b.StopTimer()
		a := require.New(b)
		a.Len(r.waiting, cfg.entries)
		a.Equal(cfg.entries*int(limits.age)/8, r.history.count)
		b.ReportMetric(float64(heldHistoryV3()-before)/1048576, "held-MiB")
		b.ReportMetric(float64(r.history.count), "operations")
		for range (cfg.channels + v3SweepBatch - 1) / v3SweepBatch {
			a.NoError(r.sweep())
		}
		a.Empty(r.byID)
		a.Empty(r.waiting)
		a.Zero(r.history.count)
		fresh := joinRegistryV3(b, r, now, sourceV3(1))
		result, err := exerciseOperationV3(fresh, base)
		a.NoError(err)
		a.Equal(v3Registered, result.kind)
		b.StartTimer()
	}
}
