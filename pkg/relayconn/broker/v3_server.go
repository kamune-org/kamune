package broker

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/clock"
	"github.com/kamune-org/kamune/internal/peercred"
)

// A broker socket has one reader, one timer owner, and a writer shared
// by immediate flights and timed notices. The writer lock never
// protects protocol state. A stale ticket cannot become a datagram.
type serviceDriverV3 struct {
	v3Redacted
	*v3SetupService
	pc     net.PacketConn
	ctx    context.Context
	cancel context.CancelFunc
	done   chan error
	writer sync.Mutex
}

// Bound the entire live channel population by the retained request
// history. At the shortest lease, even an eight-second refresh cycle
// uses only 5,760 of each channel's 8,192 requests in six minutes.
func serviceCapsV3() (v3SetupLimits, v3RegistryLimits, v3Limits) {
	setup, cfg := setupCapsV3(), registryCapsV3()
	cfg.channels, cfg.perChannel = 512, 128
	cfg.entries = cfg.channels * cfg.perChannel
	setup.service.channels = cfg.channels
	return setup, cfg, v3Limits{
		age: 360, idle: 120, records: 8192, bytes: 16 << 20,
	}
}

// Serve owns one unconnected socket on a concrete IPv4 address. All
// channels and registrations are retired before it returns. A broker
// is always public, independent of the relay's access policy.
func Serve(ctx context.Context, pc *net.UDPConn,
	signer peercred.BrokerSigner, lease time.Duration,
) error {
	if pc == nil {
		return errV3Source
	}
	defer func() { _ = pc.Close() }()
	local, ok := udpAddressV3(pc.LocalAddr())
	if !ok || local.Addr().IsUnspecified() || pc.RemoteAddr() != nil {
		return errV3Source
	}
	return servePacketsV3(ctx, pc, local, signer, lease)
}

func servePacketsV3(
	ctx context.Context, pc net.PacketConn, local netip.AddrPort,
	signer peercred.BrokerSigner, lease time.Duration,
) error {
	setup, cfg, limits := serviceCapsV3()
	cfg.lease.interval = lease
	s, err := setupWithRegistryV3(clock.Real(), local,
		socketGenerationV3.Add(1), signer, setup, cfg)
	if err != nil {
		return err
	}
	s.limits = limits
	d := startServiceV3(ctx, pc, s)
	return <-d.done
}

func startServiceV3(ctx context.Context, pc net.PacketConn,
	s *v3SetupService,
) *serviceDriverV3 {
	d := &serviceDriverV3{
		v3SetupService: s, pc: pc, done: make(chan error, 1),
	}
	d.ctx, d.cancel = context.WithCancel(ctx)
	out := make(chan v3Reply, v3SweepBatch)
	results := make(chan error, 3)
	var wg sync.WaitGroup
	wg.Go(func() { results <- s.run(d.ctx, out) })
	wg.Go(func() { results <- d.listen() })
	wg.Go(func() { results <- d.send(out) })
	go func() {
		err := <-results
		d.cancel()
		_ = pc.Close()
		wg.Wait()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		d.done <- err
		close(d.done)
	}()
	return d
}

func (d *serviceDriverV3) send(out <-chan v3Reply) error {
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
}

// A stale ticket, exhausted channel or unreachable client can lose
// its own response. It must not tear down the shared UDP socket.
func (d *serviceDriverV3) fatal(err error) error {
	if errors.Is(err, errV3Clock) || errors.Is(err, net.ErrClosed) {
		return err
	}
	return d.ctx.Err()
}

func (d *serviceDriverV3) write(
	route v3Route, data []byte, until time.Time,
) error {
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
		return d.fatal(err)
	}
	return d.fatal(d.write(p.route, p.wire, time.Now().Add(time.Second)))
}

func (d *serviceDriverV3) setup(route v3Route, raw []byte) error {
	d.writer.Lock()
	defer d.writer.Unlock()
	flight, err := d.receive(route, raw)
	if err != nil {
		return d.fatal(err)
	}
	until := time.Now().Add(time.Second)
	for _, data := range flight {
		if err := d.write(route, data, until); err != nil {
			return d.fatal(err)
		}
	}
	return nil
}

func (d *serviceDriverV3) listen() error {
	var buf [readBufSize]byte
	streak := 0
	var delay time.Duration
	for {
		n, addr, err := d.pc.ReadFrom(buf[:])
		if err != nil {
			if cause := d.fatal(err); cause != nil {
				return cause
			}
			streak = min(v3ErrorBurst, streak+1)
			if streak == v3ErrorBurst {
				delay = min(time.Second, max(5*time.Millisecond, delay*2))
				if !pauseV3(d.ctx.Done(), delay) {
					return d.ctx.Err()
				}
			}
			continue
		}
		streak, delay = 0, 0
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
			if cause := d.fatal(err); cause != nil {
				return cause
			}
			continue
		}
		for _, reply := range []v3Reply{out.sender, out.waiting} {
			if err := d.dispatch(reply); err != nil {
				return err
			}
		}
	}
}
