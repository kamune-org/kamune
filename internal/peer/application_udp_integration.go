//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/udppath"
)

const punchWindow = 10 * time.Second

var ErrDirectPunch = errors.New("direct UDP path unavailable")

// Reserve a single setup before binding. Open transfers the permit to
// begin and the socket to the listener or the established dial path.
type directSelection struct {
	socket              *net.UDPConn
	pool                *admission
	order               *brokerPeerOrder
	target              netip.AddrPort
	listen, transferred bool
	used                atomic.Bool
}

type V3TestDirectUDP struct {
	routingSecret
	order *directUDP
}

func (a *V3TestApplication) PrepareUDP(
	ctx context.Context, local, target netip.AddrPort, listen bool,
	previous *V3TestBrokerChat,
) (V3TestDirectUDP, error) {
	var zero V3TestDirectUDP
	broadcast := netip.AddrFrom4([4]byte{255, 255, 255, 255})
	ip := target.Addr()
	if !local.IsValid() || !target.IsValid() || target.Port() == 0 ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" ||
		ip == broadcast || local.Addr() == broadcast ||
		local.Addr().Zone() != "" || local.Addr().IsMulticast() ||
		ip.Is4In6() || local.Addr().Is4In6() ||
		ip.BitLen() != local.Addr().BitLen() {
		return zero, ErrRouting
	}
	pin, err := a.relay.peers.pins.Snapshot(ctx)
	if err != nil {
		return zero, err
	}
	verify := a.pinnedVerifier(pin, listen)
	d, err := a.relay.selectUDP(ctx, pin.Identity, verify)
	if err != nil {
		return zero, err
	}
	s := &directSelection{pool: a.tcp, target: target, listen: listen}
	var loss *droppedChat
	if previous != nil {
		if !previous.directUDP {
			return zero, ErrRouting
		}
		loss, err = a.loss(ctx, *previous, false)
		if err != nil || loss.prior.Before != d.before {
			return zero, ErrPairStale
		}
	}
	side := dialer
	if listen {
		side = listener
	}
	x, err := d.peers.setup(ctx, side, verify)
	if err != nil {
		return zero, err
	}
	s.order = &brokerPeerOrder{x: x, peers: d.peers.peers,
		expected: d.pin.Identity, verify: verify}
	if err = x.selectDirect(loss); err != nil {
		return zero, errors.Join(err, s.order.release())
	}
	network := "udp4"
	if ip.Is6() {
		network = "udp6"
	}
	s.socket, err = net.ListenUDP(network, net.UDPAddrFromAddrPort(local))
	if err != nil {
		return zero, errors.Join(err, s.order.release())
	}
	if previous != nil {
		if _, err = a.loss(ctx, *previous, true); err != nil {
			return zero, errors.Join(err, s.socket.Close(), s.order.release())
		}
	}
	d.selection = s
	// Shutdown also joins a prepared driver that never reaches Open.
	//nolint:contextcheck // Child setup includes retirement by the owner.
	context.AfterFunc(x.ctx, func() {
		if s.used.CompareAndSwap(false, true) {
			_ = s.socket.Close()
			_ = s.order.release()
		}
	})
	return V3TestDirectUDP{order: d}, nil
}

func (u V3TestDirectUDP) Address() string {
	return u.order.selection.socket.LocalAddr().String()
}

// Exercise a real socket failure without sending an authenticated close.
func (u V3TestDirectUDP) DropSocket() error {
	return u.order.selection.socket.Close()
}

func (u V3TestDirectUDP) Open(
	parent context.Context,
) (_ V3TestBrokerChat, err error) {
	var zero V3TestBrokerChat
	d := u.order
	if d == nil || !d.selection.used.CompareAndSwap(false, true) {
		return zero, ErrRouting
	}
	s := d.selection
	wake := context.AfterFunc(parent, s.order.x.cancel)
	defer wake()
	defer func() {
		if !s.transferred {
			_ = s.socket.Close()
		}
		err = errors.Join(err, s.order.release())
	}()
	// The original setup deadline and the owner's cancellation
	// remain in force even if the caller supplies a longer budget.
	//nolint:contextcheck // setup is a child of the preparation context
	return d.openSelected(s.order.x.ctx)
}

func (d *directUDP) openSelected(
	ctx context.Context,
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	s := d.selection
	if !s.listen {
		return d.dial(ctx, s.target, "")
	}
	limits := udppath.Limits{MaxPaths: 1, MaxPending: 1}
	l, err := d.listen(ctx, s.socket, s.target.Addr(), s.pool, limits)
	if err != nil {
		return zero, err
	}
	s.transferred = true
	defer l.close()
	kicks, stop := context.WithTimeout(ctx, punchWindow)
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.kick(kicks, s)
	}()
	path, err := l.server.Accept()
	at := time.Now()
	stop()
	<-done
	if err != nil {
		return zero, err
	}
	return l.acceptPath(path, at)
}

// Only the listener sends NAT kicks. HELLO opens the dialer's mapping.
// The configured port is a kick target, never a source-port constraint.
func (l *udpListener) kick(ctx context.Context, s *directSelection) {
	bursts := time.NewTicker(2 * time.Second)
	defer bursts.Stop()
	for range 5 {
		for i := range 5 {
			select {
			case <-ctx.Done():
				return
			case <-l.epoch:
				return
			case <-l.owner:
				return
			default:
			}
			_, _ = s.socket.WriteToUDPAddrPort([]byte{0}, s.target)
			if i < 4 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-bursts.C:
		}
	}
}
