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
type serviceDriver struct {
	redacted
	*setupService
	pc     net.PacketConn
	ctx    context.Context
	cancel context.CancelFunc
	done   chan error
	writer sync.Mutex
}

// Bound the entire live channel population by the retained request
// history. At the shortest lease, even an eight-second refresh cycle
// uses only 5,760 of each channel's 8,192 requests in six minutes.
func serviceCaps() (setupLimits, registryLimits, channelLimits) {
	setup, cfg := setupCaps(), registryCaps()
	cfg.channels, cfg.perChannel = 512, 128
	cfg.entries = cfg.channels * cfg.perChannel
	setup.service.channels = cfg.channels
	return setup, cfg, channelLimits{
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
		return errSource
	}
	defer func() { _ = pc.Close() }()
	local, ok := udpAddress(pc.LocalAddr())
	if !ok || local.Addr().IsUnspecified() || pc.RemoteAddr() != nil {
		return errSource
	}
	return servePackets(ctx, pc, local, signer, lease)
}

func servePackets(
	ctx context.Context, pc net.PacketConn, local netip.AddrPort,
	signer peercred.BrokerSigner, lease time.Duration,
) error {
	setup, cfg, limits := serviceCaps()
	cfg.lease.interval = lease
	s, err := setupWithRegistry(clock.Real(), local,
		socketGeneration.Add(1), signer, setup, cfg)
	if err != nil {
		return err
	}
	s.limits = limits
	d := startService(ctx, pc, s)
	return <-d.done
}

func startService(ctx context.Context, pc net.PacketConn,
	s *setupService,
) *serviceDriver {
	d := &serviceDriver{
		setupService: s, pc: pc, done: make(chan error, 1),
	}
	d.ctx, d.cancel = context.WithCancel(ctx)
	out := make(chan serviceReply, sweepBatch)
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

func (d *serviceDriver) send(out <-chan serviceReply) error {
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
func (d *serviceDriver) fatal(err error) error {
	if errors.Is(err, errClock) || errors.Is(err, net.ErrClosed) {
		return err
	}
	return d.ctx.Err()
}

func (d *serviceDriver) write(
	route wireRoute, data []byte, until time.Time,
) error {
	if route.socket != d.socket || route.local != d.local {
		return errSource
	}
	if err := d.ctx.Err(); err != nil {
		return err
	}
	if !time.Now().Before(until) {
		return errExpired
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

func (d *serviceDriver) dispatch(reply serviceReply) error {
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

func (d *serviceDriver) setup(route wireRoute, raw []byte) error {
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

func (d *serviceDriver) listen() error {
	var buf [readBufSize]byte
	streak := 0
	var delay time.Duration
	for {
		n, addr, err := d.pc.ReadFrom(buf[:])
		if err != nil {
			if cause := d.fatal(err); cause != nil {
				return cause
			}
			streak = min(errorBurst, streak+1)
			if streak == errorBurst {
				delay = min(time.Second, max(5*time.Millisecond, delay*2))
				if !pause(d.ctx.Done(), delay) {
					return d.ctx.Err()
				}
			}
			continue
		}
		streak, delay = 0, 0
		remote, ok := udpAddress(addr)
		if !ok || remote.Port() == 0 {
			continue
		}
		route := wireRoute{local: d.local, remote: remote, socket: d.socket}
		raw := buf[:n]
		p, err := parse(raw)
		if err != nil {
			continue
		}
		if p.kind != kindRecord {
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
		for _, reply := range []serviceReply{out.sender, out.waiting} {
			if err := d.dispatch(reply); err != nil {
				return err
			}
		}
	}
}
