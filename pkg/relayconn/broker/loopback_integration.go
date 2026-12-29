//go:build kamune_v3_integration

package broker

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/peercred"
)

// Confine this network to pre-bound udp4 loopback sockets.
// Simulate fixed external endpoints with documentation addresses.
// Every datagram still traverses the kernel. The normal policy, including
// rejection of an actual loopback Match, remains in force above this.
type nativePeerSocket struct {
	net.PacketConn
	in, out map[netip.AddrPort]netip.AddrPort
	local   netip.AddrPort
}

func TestSockets(
	t testing.TB, addresses ...netip.AddrPort,
) map[netip.AddrPort]net.PacketConn {
	t.Helper()
	if !testing.Testing() {
		return nil
	}
	in := make(map[netip.AddrPort]netip.AddrPort)
	out := make(map[netip.AddrPort]netip.AddrPort)
	pcs := make(map[netip.AddrPort]net.PacketConn)
	for _, addr := range addresses {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		physical, _ := udpAddress(pc.LocalAddr())
		in[physical], out[addr] = addr, physical
		pcs[addr] = &nativePeerSocket{PacketConn: pc, local: addr, in: in, out: out}
	}
	return pcs
}

func (s *nativePeerSocket) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(s.local)
}

func (s *nativePeerSocket) WriteTo(raw []byte, to net.Addr) (int, error) {
	addr, ok := udpAddress(to)
	dst, known := s.out[addr]
	if !ok || !known || !dst.Addr().IsLoopback() {
		return 0, errDestination
	}
	return s.PacketConn.WriteTo(raw, net.UDPAddrFromAddrPort(dst))
}

func (s *nativePeerSocket) ReadFrom(raw []byte) (int, net.Addr, error) {
	for {
		n, from, err := s.PacketConn.ReadFrom(raw)
		if err != nil {
			return n, nil, err
		}
		src, ok := udpAddress(from)
		if addr, known := s.in[src]; ok && known {
			return n, net.UDPAddrFromAddrPort(addr), nil
		}
	}
}

func TestServe(
	ctx context.Context, pc net.PacketConn, signer peercred.BrokerSigner,
) error {
	s, ok := pc.(*nativePeerSocket)
	if !testing.Testing() || !ok {
		return errSource
	}
	defer func() { _ = pc.Close() }()
	return servePackets(ctx, pc, s.local, signer, 30*time.Second)
}

// Exchange only the physical loopback addresses of two test processes
// before either starts reading or writing. The simulated endpoints stay
// fixed even across an independent restart of both socket pools.
func TestLink(
	t testing.TB, sockets map[netip.AddrPort]net.PacketConn,
	other map[netip.AddrPort]netip.AddrPort,
) map[netip.AddrPort]netip.AddrPort {
	t.Helper()
	local := make(map[netip.AddrPort]netip.AddrPort)
	for addr, pc := range sockets {
		s, ok := pc.(*nativePeerSocket)
		if !testing.Testing() || !ok || addr != s.local {
			t.Fatal(errSource)
		}
		local[addr] = s.out[addr]
		if len(local) != 1 {
			continue
		}
		for external, physical := range other {
			if !physical.Addr().IsLoopback() || physical.Port() == 0 ||
				s.out[external].IsValid() || s.in[physical].IsValid() {
				t.Fatal(errDestination)
			}
			s.out[external], s.in[physical] = physical, external
		}
	}
	return local
}

func (c *Client) TestSocket(
	open func(context.Context) (net.PacketConn, error),
) {
	if testing.Testing() {
		c.socket = open
	}
}
