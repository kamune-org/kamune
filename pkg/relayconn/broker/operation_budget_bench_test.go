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
func exerciseOperation(
	p registryPeer, op operation,
) (operation, error) {
	body, err := op.encode(c2S, useReusable)
	if err != nil {
		return operation{}, err
	}
	wire, err := p.client.seal(p.client.ch.route, body)
	clear(body)
	if err != nil {
		return operation{}, err
	}
	replies, err := p.r.ingest(nil, p.service.ch.route, wire)
	if err != nil {
		return operation{}, err
	}
	packet, err := p.r.seal(replies.sender)
	if err != nil {
		return operation{}, err
	}
	raw, err := p.client.open(p.client.ch.route, packet.wire)
	if err != nil {
		return operation{}, err
	}
	defer clear(raw)
	return decodeOperation(raw, s2C, useReusable)
}

// Stagger 400 channels over 30 seconds. Each channel holds 250
// registrations and renews every 30 seconds with zero jitter. Drive
// traffic up to the first shared history rejection with all default
// admission limits in force. Run with -benchtime=1x.
func BenchmarkSustainedRegistry(b *testing.B) {
	const channels, perChannel = 400, 250
	a := require.New(b)
	for b.Loop() {
		b.StopTimer()
		cfg := registryCaps()
		r, now := testRegistry(b, cfg)
		peers := make([]registryPeer, channels)
		refs := make([][perChannel]registrationRef, channels)
		for i := range peers {
			peers[i] = joinRegistry(b, r, now, source(i*256+1))
		}
		base := testRegister(1, roleListen, useReusable)
		start := now.Now()
		before := heldHistory()
		var last registryPeer
		var previous, grant operation
		b.StartTimer()
	fill:
		for second := 0; second < int(testLimits().age); second++ {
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
						op = operation{kind: opRefresh, ref: refs[i][j]}
					}
					op.opTuple = opTuple{uint64(j + 1), uint64(round + 1), uint64(round*perChannel + j + 1)}
					result, err := exerciseOperation(p, op)
					if errors.Is(err, errLimit) && r.history.count == cfg.history.ids {
						break fill
					}
					if err != nil || result.kind != opRegistered || result.opTuple != op.opTuple {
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
		recovered, err := exerciseOperation(last, previous)
		a.NoError(err)
		a.Equal(grant, recovered)
		a.Equal(cfg.history.ids, r.history.count)
		held := heldHistory() - before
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
func BenchmarkServiceRenewals(b *testing.B) {
	_, cfg, limits := serviceCaps()
	cfg.lease.interval = 20 * time.Second
	for b.Loop() {
		b.StopTimer()
		r, now := testRegistry(b, cfg)
		peers := make([]registryPeer, cfg.channels)
		refs := make([]registrationRef, cfg.entries)
		for i := range peers {
			ip := source((i/2)*256 + 1).Addr()
			peers[i] = joinRegistry(b, r, now, netip.AddrPortFrom(ip, uint16(4500+i%2)))
			peers[i].client.ch.limits = limits
			peers[i].service.ch.limits = limits
		}
		base := testRegister(1, roleListen, useReusable)
		before := heldHistory()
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
						op = operation{kind: opRefresh, ref: refs[k]}
					}
					op.opTuple = opTuple{uint64(j + 1), uint64(round + 1), uint64(round*cfg.perChannel + j + 1)}
					result, err := exerciseOperation(peers[i], op)
					if err != nil || result.kind != opRegistered || result.opTuple != op.opTuple {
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
		b.ReportMetric(float64(heldHistory()-before)/1048576, "held-MiB")
		b.ReportMetric(float64(r.history.count), "operations")
		for range (cfg.channels + sweepBatch - 1) / sweepBatch {
			a.NoError(r.sweep())
		}
		a.Empty(r.byID)
		a.Empty(r.waiting)
		a.Zero(r.history.count)
		fresh := joinRegistry(b, r, now, source(1))
		result, err := exerciseOperation(fresh, base)
		a.NoError(err)
		a.Equal(opRegistered, result.kind)
		b.StartTimer()
	}
}
