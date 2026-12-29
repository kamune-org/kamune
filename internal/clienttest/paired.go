//go:build kamune_v3_integration

package clienttest

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

// Two independent Go test binaries use only pre-bound loopback ports.
type Mappings = map[netip.AddrPort]netip.AddrPort

var BrokerAddress = netip.MustParseAddrPort("127.0.0.1:7500")

type Pool struct {
	Sockets map[netip.AddrPort]net.PacketConn
	current net.PacketConn
	peers   []netip.AddrPort
	mu      sync.Mutex
}

func NewPool(t testing.TB, bus bool) *Pool {
	t.Helper()
	p := new(Pool)
	ip := netip.MustParseAddr("192.0.2.1")
	if !bus {
		ip = netip.MustParseAddr("192.0.2.2")
	}
	for i := uint16(7501); i < 7509; i++ {
		p.peers = append(p.peers, netip.AddrPortFrom(ip, i))
	}
	all := p.peers
	if bus {
		all = append(all, BrokerAddress)
	}
	p.Sockets = broker.V3TestSockets(t, all...)
	return p
}

func (p *Pool) Install(c *client.V3Client) {
	c.V3TestBrokerSocket(func(context.Context) (net.PacketConn, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if len(p.peers) == 0 {
			return nil, net.ErrClosed
		}
		p.current = p.Sockets[p.peers[0]]
		p.peers = p.peers[1:]
		return p.current, nil
	})
}

func (p *Pool) Drop(t testing.TB) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == nil || p.current.Close() != nil {
		t.Fatal("missing UDP path")
	}
	p.current = nil
}
