//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/pkg/attest"
)

// One explicit peer choice on the same tagged owner as TCP, relay and
// broker chats. No service grant, route search, or stored knock key.
type directUDP struct {
	routingSecret
	peers        V3TestBrokerPeers
	verify       V3TestBrokerVerifier
	owner, epoch <-chan struct{}
	pin          peerpin.Revision
	before       peerstate.PairRevision
}

func (p V3TestBrokerPeers) selectUDP(
	ctx context.Context, expected attest.PublicIdentity,
	verify V3TestBrokerVerifier,
) (*directUDP, error) {
	if p.peers == nil || verify == nil {
		return nil, ErrState
	}
	o := p.peers.owner
	pin, err := p.peers.pins.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if err := o.checkBrokerPin(pin, expected); err != nil {
		return nil, err
	}
	before, epoch, err := p.peers.ledger.CaptureDirectPair(ctx, pin)
	if err != nil {
		return nil, err
	}
	return &directUDP{
		peers: p, verify: verify, owner: o.brokerStop(), epoch: epoch,
		pin: pin, before: before,
	}, nil
}

func (d *directUDP) knock(ctx context.Context) (knockKey, error) {
	o := d.peers.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	var key knockKey
	if o.routeStop != d.owner || d.owner == nil {
		return key, ErrShutdown
	}
	err := o.read(d.pin, func(l *peerstate.Ledger) error {
		r := l.Peers[d.pin.Identity]
		p := pairedSetup{before: d.before, epoch: d.epoch}
		if !p.permits(r) {
			return ErrPairStale
		}
		if err := peerpin.CheckContext(ctx); err != nil {
			return err
		}
		pair, err := newPairRoutes(d.before.Local, d.before.Remote, r.Root[:])
		if err != nil {
			return err
		}
		defer pair.discard()
		key, err = pair.knock()
		return err
	})
	if err != nil {
		key.discard()
	}
	return key, err
}

// Reserve outgoing continuations before the first HELLO. For incoming
// paths defer the prior-ID lookup until the authenticated request.
func (d *directUDP) begin(
	ctx context.Context, side role, prior sessionID, path directPairPath,
) (*brokerPeerOrder, error) {
	p := d.peers
	if err := p.acquire(ctx, d.verify); err != nil {
		return nil, err
	}
	o := p.peers.owner
	x, err := o.beginFor(ctx, side, prior, true, p.peers.pins)
	if err != nil {
		<-p.peers.pending
		return nil, err
	}
	end, _ := ctx.Deadline()
	o.book.mu.Lock()
	path.driver = x
	x.paired = &pairedSetup{
		direct: &path, before: d.before, owner: d.owner, epoch: d.epoch,
		disabled: ctx.Done(), caller: ctx.Done(), end: end,
	}
	if x.pin != d.pin || o.routeStop != d.owner ||
		prior != "" && x.plan.Before != d.before {
		err = ErrPairStale
	} else {
		err = x.checkPaired(ctx)
	}
	o.book.mu.Unlock()
	if err == nil {
		err = x.enter()
	}
	if err != nil {
		<-p.peers.pending
		return nil, errors.Join(err, x.abandon())
	}
	return &brokerPeerOrder{x: x, peers: p.peers, expected: d.pin.Identity,
		verify: d.verify}, nil
}

func (q *brokerPeerOrder) directPolicy(addr netip.AddrPort) policy {
	route := path{remote: addr, returnRoutable: true}
	p := q.policy(route.withPeers(q.expected))
	p.pins = reconnectPins{q.x}
	return p
}

func (d *directUDP) dial(
	ctx context.Context, target netip.AddrPort, prior sessionID,
) (_ V3TestBrokerChat, err error) {
	var zero V3TestBrokerChat
	q, err := d.begin(ctx, dialer, prior, directPairPath{})
	if err != nil {
		return zero, err
	}
	defer func() { err = errors.Join(err, q.release()) }()
	defer q.x.watchPaired()()
	return q.dialUDP(d, target)
}

func (q *brokerPeerOrder) dialUDP(
	d *directUDP, target netip.AddrPort,
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	x := q.x
	ctx := x.ctx
	pending, first, err := q.directPolicy(target).start(ctx)
	if err != nil {
		return zero, err
	}
	defer pending.discard()
	key, err := d.knock(ctx)
	if err != nil {
		return zero, err
	}
	defer key.discard()
	pc, err := new(net.ListenConfig).ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return zero, err
	}
	p, err := udppath.Dial(ctx, pc, target, udppath.Config{KnockKey: key.value[:]})
	key.discard()
	if err != nil {
		return zero, errors.Join(err, pc.Close())
	}
	at := time.Now()
	w, err := openPathKCP(p)
	if err != nil {
		return zero, err
	}
	stop := context.AfterFunc(ctx, func() { _ = w.Close() })
	v, err := framedResponder(pending, w, first, at, x.paired.end)
	var r directResult
	if err == nil {
		defer v.h.discard()
		opts := directOptions{prior: sessionID(x.plan.Requested)}
		r, err = x.dialVerified(v, w, opts)
	}
	if !stop() {
		err = errors.Join(err, ctx.Err())
	}
	return finishDirectUDP(ctx, w, r, err)
}

type udpListener struct {
	*directUDP
	ctx      context.Context
	cancel   context.CancelFunc
	server   *udppath.Server
	pool     *admission
	stopped  chan struct{}
	revision udppath.Direct
}

func (d *directUDP) listen(
	ctx context.Context, pc net.PacketConn, source netip.Addr,
	pool *admission, limits udppath.Limits,
) (*udpListener, error) {
	if _, ok := ctx.Deadline(); !ok || pool == nil {
		return nil, ErrState
	}
	key, err := d.knock(ctx)
	if err != nil {
		return nil, err
	}
	defer key.discard()
	child, cancel := context.WithCancel(ctx)
	g := udppath.DirectGuard{Owner: d.owner, Pair: d.epoch, Listener: child.Done()}
	s, rev, err := g.NewBoundPair(pc, udppath.Config{Limits: limits}, source,
		d.before.Generation, key.value[:])
	if err != nil {
		cancel()
		return nil, err
	}
	l := &udpListener{
		directUDP: d, ctx: child, cancel: cancel, pool: pool,
		server: s, revision: rev, stopped: make(chan struct{}),
	}
	go func() {
		defer close(l.stopped)
		select {
		case <-child.Done():
		case <-d.owner:
		case <-d.epoch:
		}
		// Keep accepted paths independent. The setup watcher handles
		// cancellation and the exact post-suspension Stop exception.
		_ = s.Close()
	}()
	return l, nil
}

func (l *udpListener) close() {
	l.cancel()
	<-l.stopped
}

func (l *udpListener) accept() (V3TestBrokerChat, error) {
	p, err := l.server.Accept()
	if err != nil {
		return V3TestBrokerChat{}, err
	}
	return l.acceptPath(p, time.Now())
}

func (l *udpListener) acceptPath(
	p *udppath.Path, at time.Time,
) (_ V3TestBrokerChat, err error) {
	var zero V3TestBrokerChat
	path := directPairPath{original: l.revision, path: p}
	q, err := l.begin(l.ctx, listener, "", path)
	if err != nil {
		return zero, errors.Join(err, p.Close())
	}
	defer func() { err = errors.Join(err, q.release()) }()
	x := q.x
	defer x.watchPaired()()
	w, err := openPathKCP(p)
	if err != nil {
		return zero, err
	}
	s, err := l.pool.enter(x.ctx, incoming{
		start: at, wire: w, policy: q.directPolicy(p.RemoteAddr()),
	})
	if err != nil {
		return zero, err
	}
	r, err := x.acceptPeer(s, directOptions{})
	if r.outcome == busy || r.outcome == stop {
		s.lingerRefusal(w.Conn.(*kcp.UDPSession).GetSRTT())
	}
	err = errors.Join(err, s.release(err == nil))
	return finishDirectUDP(x.ctx, w, r, err)
}

func finishDirectUDP(
	ctx context.Context, w stream, r directResult, err error,
) (V3TestBrokerChat, error) {
	if err == nil {
		err = peerpin.CheckContext(ctx)
	}
	if err == nil {
		err = w.SetDeadline(time.Time{})
	}
	if err != nil {
		if r.recordState != nil {
			r.interrupt()
		}
		return V3TestBrokerChat{}, errors.Join(err, w.Close())
	}
	return V3TestBrokerChat{r: r.records, id: r.id, reading: new(atomic.Bool)}, nil
}
