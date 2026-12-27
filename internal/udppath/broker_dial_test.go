package udppath

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

type punchTrace struct {
	mu                     sync.Mutex
	start                  time.Time
	hellos, inits, accepts [][]byte
	times                  []time.Duration
}

func (h *punchTrace) packet(raw []byte, drop byte, pass int) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	var flight *[][]byte
	switch raw[0] {
	case typeHello:
		flight = &h.hellos
	case typeInit:
		flight = &h.inits
	case typeAccept:
		flight = &h.accepts
	default:
		return 1
	}
	*flight = append(*flight, bytes.Clone(raw))
	if raw[0] != typeAccept {
		h.times = append(h.times, time.Since(h.start))
	}
	if raw[0] == drop && len(*flight) != pass {
		return 0
	}
	return 1
}

func TestBrokerDialRetries(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop byte
		pass int
	}{
		{"no cookie", typeHello, 0},
		{"all init lost", typeInit, 0},
		{"all accept lost", typeAccept, 0},
		{"only final init arrives", typeInit, 3},
		{"only final accept arrives", typeAccept, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				n := udptest.New()
				s := startServer(t, n, "127.0.0.1:0", Config{})
				defer s.Close()
				pc := dialPC(t, n)
				defer pc.Close()
				h := punchTrace{start: time.Now()}
				n.SetFilter(func(_, _ netip.AddrPort, b []byte) int { return h.packet(b, tc.drop, tc.pass) })
				p, err := DialBroker(t.Context(), pc, listenAddr(s), h.start, time.Time{})
				synctest.Wait()
				if tc.pass == 0 {
					a.ErrorIs(err, ErrPunchExhausted)
					a.Nil(p)
					a.NoError(pc.SetDeadline(time.Time{}))
				} else {
					a.NoError(err)
					defer p.Close()
					a.NotZero(p.Conv())
				}
				if tc.drop == typeHello {
					a.Equal(10*time.Second, time.Since(h.start))
					a.Equal([]time.Duration{0, 500e6, 1500e6, 3500e6, 7500e6}, h.times)
					a.Len(h.hellos, 5)
					a.Empty(h.inits)
					for _, raw := range h.hellos {
						a.Len(raw, 1200)
						a.Equal(h.hellos[0], raw)
					}
					return
				}
				a.Len(h.hellos, 1)
				a.Len(h.inits, 3)
				a.Equal([]time.Duration{0, 0, 250e6, 750e6}, h.times)
				m, err := parseHello(h.hellos[0])
				a.NoError(err)
				a.NotZero(m.cid)
				for _, raw := range h.inits {
					a.Equal(h.inits[0], raw)
					x, err := parseInit(raw)
					a.NoError(err)
					a.Equal(m.cid, x.cid)
				}
				if tc.drop == typeAccept {
					a.Len(h.accepts, 3)
					for _, raw := range h.accepts {
						a.Equal(h.accepts[0], raw)
					}
					a.Equal(1, s.pathCount())
				}
				if tc.pass == 0 {
					a.Equal(1750*time.Millisecond, time.Since(h.start))
				} else {
					a.Equal(750*time.Millisecond, time.Since(h.start))
					a.Equal(m.cid, p.Conv())
				}
			})
		})
	}
}

// The responder holds the first valid ACCEPT through the final wait.
// Every INIT is checked against the first one, even after a new COOKIE.
func TestBrokerDialFinalWait(t *testing.T) {
	for _, offset := range []time.Duration{-1, 0, 1} {
		t.Run(offset.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				n := udptest.New()
				client, server := dialPC(t, n), dialPC(t, n)
				defer client.Close()
				defer server.Close()
				addr, _ := udpSource(server.LocalAddr())
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				type result struct {
					p   *Path
					err error
				}
				done := make(chan result, 1)
				now := time.Now()
				go func() {
					p, err := DialBroker(ctx, client, addr, now, time.Time{})
					done <- result{p, err}
				}()
				buf := make([]byte, 1232)
				size, src, err := server.ReadFrom(buf)
				a.NoError(err)
				hello, err := parseHello(buf[:size])
				a.NoError(err)
				write := func(raw []byte) {
					_, err := server.WriteTo(raw, src)
					a.NoError(err)
				}
				cookie := encodeCookie(hello.cid, [cookieLen]byte{1})
				n.Inject(netip.MustParseAddrPort("127.0.0.2:80"), src.(*net.UDPAddr).AddrPort(), cookie)
				write(encodeCookie(hello.cid^1, [cookieLen]byte{9}))
				write(cookie)
				size, _, err = server.ReadFrom(buf)
				a.NoError(err)
				init := bytes.Clone(buf[:size])
				m, err := parseInit(init)
				a.NoError(err)
				a.Equal([cookieLen]byte{1}, m.cookie)
				reply, err := responderAccept(m, 1)
				a.NoError(err)
				bad := bytes.Clone(reply.pkt)
				bad[len(bad)-1] ^= 1
				write(bad)
				write(encodeCookie(hello.cid, [cookieLen]byte{2}))
				for range 2 {
					size, _, err = server.ReadFrom(buf)
					a.NoError(err)
					a.Equal(init, buf[:size])
				}
				a.Equal(750*time.Millisecond, time.Since(now))
				time.Sleep(time.Second + offset)
				write(reply.pkt)
				got := <-done
				if offset < 0 {
					a.NoError(got.err)
					a.Equal(hello.cid, got.p.Conv())
					a.NoError(got.p.Close())
				} else {
					a.ErrorIs(got.err, ErrPunchExhausted)
					a.Nil(got.p)
				}
			})
		})
	}
}

type punchConn struct {
	net.PacketConn
	writes                      int
	block                       chan struct{}
	read, write                 time.Time
	failClear, short, transient bool
}

func (p *punchConn) SetWriteDeadline(dl time.Time) error {
	p.write = dl
	return p.PacketConn.SetWriteDeadline(dl)
}

func (p *punchConn) SetReadDeadline(dl time.Time) error {
	p.read = dl
	return p.PacketConn.SetReadDeadline(dl)
}

func (p *punchConn) SetDeadline(dl time.Time) error {
	if dl.IsZero() && p.failClear {
		return io.ErrClosedPipe
	}
	p.read, p.write = dl, dl
	if !dl.IsZero() && p.block != nil {
		close(p.block)
	}
	return p.PacketConn.SetDeadline(dl)
}

func (p *punchConn) WriteTo(raw []byte, to net.Addr) (int, error) {
	p.writes++
	if p.short {
		return len(raw) - 1, nil
	}
	if p.block != nil {
		<-p.block
		return 0, os.ErrDeadlineExceeded
	}
	return p.PacketConn.WriteTo(raw, to)
}

func (p *punchConn) ReadFrom(raw []byte) (int, net.Addr, error) {
	if p.transient {
		return 0, nil, io.ErrShortBuffer
	}
	return p.PacketConn.ReadFrom(raw)
}

func TestBrokerDialBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		n := udptest.New()
		pc := &punchConn{PacketConn: dialPC(t, n)}
		defer pc.Close()
		addr := netip.MustParseAddrPort("127.0.0.1:44444")
		for _, start := range []time.Time{{}, time.Now().Add(1), time.Now().Add(-10 * time.Second)} {
			_, err := DialBroker(t.Context(), pc, addr, start, time.Time{})
			a.ErrorIs(err, ErrPunchExhausted)
		}
		now := time.Now()
		_, err := DialBroker(t.Context(), pc, addr, now, now)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Zero(pc.writes)
		_, err = DialBroker(t.Context(), pc, addr, now.Add(-9*time.Second), time.Time{})
		a.ErrorIs(err, ErrPunchExhausted)
		a.Equal(2, pc.writes)
		a.Equal(time.Second, time.Since(now))
		a.True(pc.read.IsZero() && pc.write.IsZero())
		pc.writes = 0
		now = time.Now()
		pc.transient = true
		_, err = DialBroker(t.Context(), pc, addr, now, now.Add(1800*time.Millisecond))
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Equal(1800*time.Millisecond, time.Since(now))
		a.Equal(3, pc.writes)
		pc.transient = false
		pc.writes = 0
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		_, err = DialBroker(ctx, pc, addr, time.Now(), time.Time{})
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Equal(1, pc.writes)
		a.True(pc.read.IsZero() && pc.write.IsZero())
		pc.short = true
		_, err = DialBroker(t.Context(), pc, addr, time.Now(), time.Time{})
		a.ErrorIs(err, io.ErrShortWrite)
		pc.short = false
		pc.block = make(chan struct{})
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			_, err := DialBroker(ctx, pc, addr, time.Now(), time.Time{})
			done <- err
		}()
		synctest.Wait()
		stop()
		a.ErrorIs(<-done, context.Canceled)
		a.True(pc.read.IsZero() && pc.write.IsZero())
	})
}

func TestBrokerDialClearBeforeHandoff(t *testing.T) {
	for _, fail := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			a := require.New(t)
			n := udptest.New()
			s := startServer(t, n, "127.0.0.1:0", Config{})
			defer s.Close()
			pc := &punchConn{PacketConn: dialPC(t, n), failClear: fail}
			defer pc.Close()
			ctx, cancel := context.WithCancel(t.Context())
			p, err := DialBroker(ctx, pc, listenAddr(s), time.Now(), time.Time{})
			cancel()
			synctest.Wait()
			if fail {
				a.ErrorIs(err, io.ErrClosedPipe)
				a.Nil(p)
				return
			}
			a.NoError(err)
			defer p.Close()
			a.True(pc.read.IsZero() && pc.write.IsZero())
			_, err = p.WriteTo([]byte{1}, nil)
			a.NoError(err)
			peer := acceptWithin(t, s)
			defer peer.Close()
			peer.Start()
			var b [1]byte
			size, _, err := peer.ReadFrom(b[:])
			a.NoError(err)
			a.Equal(1, size)
			a.Equal(byte(1), b[0])
		})
	}
}

func TestBrokerDialCookieAge(t *testing.T) {
	a := require.New(t)
	start := time.Now()
	for _, age := range []time.Duration{cookieUseLimit - 1, cookieUseLimit, cookieUseLimit + 1} {
		n := udptest.New()
		pc := &punchConn{PacketConn: dialPC(t, n)}
		d := dialer{pc: pc, raddrUDP: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:20")),
			punch:  &punchBudget{end: start.Add(time.Hour), cancelled: t.Context().Err, cause: ErrPunchExhausted},
			nextAt: start, cookieAt: start, step: initSent, tries: 1, initPkt: make([]byte, InitSize)}
		err := d.onTimer(start.Add(age))
		a.Equal(age > cookieUseLimit, errors.Is(err, ErrPunchExhausted))
		a.Equal(age <= cookieUseLimit, pc.writes == 1)
	}
}
