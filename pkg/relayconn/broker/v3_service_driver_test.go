package broker

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/peercred"
)

// A test socket has one reader, one timer owner, and a writer shared
// by immediate flights and timed notices. The writer lock never
// protects protocol state. A stale ticket cannot become a datagram.
type serviceDriverV3 struct {
	v3Redacted
	*v3SetupService
	pc     net.PacketConn
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	writer sync.Mutex
}

func serveV3(t testing.TB, pc net.PacketConn) *serviceDriverV3 {
	t.Helper()
	return serveAsV3(t, pc, deploymentV3(t).Broker())
}

func serveAsV3(t testing.TB, pc net.PacketConn, signer peercred.BrokerSigner) *serviceDriverV3 {
	t.Helper()
	return serveLimitsV3(t, pc, signer, capsV3())
}

func serveLimitsV3(t testing.TB, pc net.PacketConn, signer peercred.BrokerSigner, limits v3Limits) *serviceDriverV3 {
	t.Helper()
	s, err := newSetupServiceV3(clock.Real(), addressOfV3(t, pc),
		socketGenerationV3.Add(1), signer, setupCapsV3())
	require.New(t).NoError(err)
	s.limits = limits
	d := &serviceDriverV3{v3SetupService: s, pc: pc}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	out := make(chan v3Reply, v3SweepBatch)
	run := func(fn func() error) {
		d.wg.Go(func() {
			if err := fn(); err != nil && d.ctx.Err() == nil {
				t.Errorf("broker test driver stopped unexpectedly: %v", err)
				d.cancel()
			}
		})
	}
	run(func() error { return s.run(d.ctx, out) })
	run(func() error {
		for {
			select {
			case <-d.ctx.Done():
				return d.ctx.Err()
			case reply := <-out:
				if err := d.dispatch(reply); err != nil {
					return err
				}
			}
		}
	})
	run(d.listen)
	t.Cleanup(d.shutdown)
	return d
}

func (d *serviceDriverV3) shutdown() {
	d.cancel()
	_ = d.pc.Close()
	d.wg.Wait()
	d.close()
}

func (d *serviceDriverV3) write(route v3Route, data []byte, until time.Time) error {
	if route.socket != d.socket || route.local != d.local {
		return errV3Source
	}
	if err := d.ctx.Err(); err != nil {
		return err
	}
	if !time.Now().Before(until) {
		return errV3Expired
	}
	if err := d.pc.SetWriteDeadline(until); err != nil {
		return err
	}
	n, err := d.pc.WriteTo(data, net.UDPAddrFromAddrPort(route.remote))
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func (d *serviceDriverV3) dispatch(reply v3Reply) error {
	if reply.channel == nil {
		return nil
	}
	d.writer.Lock()
	defer d.writer.Unlock()
	p, err := d.registry.seal(reply)
	if err != nil {
		if errors.Is(err, errV3Association) || errors.Is(err, errV3Expired) ||
			errors.Is(err, errV3Closed) {
			return nil
		}
		return err
	}
	return d.write(p.route, p.wire, time.Now().Add(time.Second))
}

func (d *serviceDriverV3) setup(route v3Route, raw []byte) error {
	d.writer.Lock()
	defer d.writer.Unlock()
	flight, err := d.receive(route, raw)
	if err != nil {
		return nil
	}
	until := time.Now().Add(time.Second)
	for _, data := range flight {
		if err := d.write(route, data, until); err != nil {
			return err
		}
	}
	return nil
}

func (d *serviceDriverV3) listen() error {
	var buf [readBufSize]byte
	for {
		n, addr, err := d.pc.ReadFrom(buf[:])
		if err != nil {
			return err
		}
		remote, ok := udpAddressV3(addr)
		if !ok || remote.Port() == 0 {
			continue
		}
		route := v3Route{local: d.local, remote: remote, socket: d.socket}
		raw := buf[:n]
		p, err := parseV3(raw)
		if err != nil {
			continue
		}
		if p.kind != v3Record {
			if err := d.setup(route, raw); err != nil {
				return err
			}
			continue
		}
		out, err := d.record(route, raw)
		if err != nil {
			continue
		}
		for _, reply := range []v3Reply{out.sender, out.waiting} {
			if err := d.dispatch(reply); err != nil {
				return err
			}
		}
	}
}

// Waiting for quiescence orders earlier work. The timer may resume
// afterwards, so take an owned snapshot before advancing test time.
type countsV3 struct {
	entries, channels, waiting, matches, retries, history int
	retry                                                 v3ID
}

func (d *serviceDriverV3) counts() countsV3 {
	d.mu.Lock()
	defer d.mu.Unlock()
	r := d.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	c := countsV3{
		entries: len(d.entries), channels: len(r.byID),
		waiting: len(r.waiting), matches: len(r.matches),
		retries: len(r.retries), history: r.history.count,
	}
	if c.retries == 1 {
		c.retry = r.retries[0].owner.journal.channel.id
	}
	return c
}
