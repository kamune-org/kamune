//go:build kamune_v3_integration

package peer

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Isolate the serial peer drivers over a framed connection with the
// exact authenticated ticket on each role. The broker suite separately
// runs protected UDP and KCP with no stream preface.
type pairedSide struct {
	routingSecret
	local   brokerPeerFixture
	route   V3TestBrokerRoute
	binding routeBinding
	path    V3TestBrokerPairPath
	ctx     context.Context
	wire    *brokerPeerWire
	open    func(context.Context) (V3TestBrokerStream, error)
	verify  V3TestBrokerVerifier
	calls   atomic.Int32
}

func newPairedSide(t testing.TB, self, other brokerPeerFixture, side role, wire net.Conn) *pairedSide {
	t.Helper()
	s := pendingPairedSide(t, self, other, side, wire)
	order, err := s.route.Order(s.ctx)
	require.New(t).NoError(err)
	s.matchOrder(t, order)
	return s
}

func pendingPairedSide(t testing.TB, self, other brokerPeerFixture, side role, wire net.Conn) *pairedSide {
	t.Helper()
	service := engine.V3TestDial
	if side == listener {
		service = engine.V3TestListen
	}
	b := routeGrant(t, self, service, byte(side))
	r := b.selectFor(t, self, other.id)
	s := &pairedSide{local: self, route: r, binding: b, ctx: brokerPeerCtx(t), wire: &brokerPeerWire{Conn: wire}}
	s.verify = func(ctx context.Context, c V3TestBrokerComparison) error {
		s.calls.Add(1)
		if !c.Pinned || c.Candidate != other.id || c.Local != self.id || c.Role != V3TestBrokerRole(side) {
			return ErrVerification
		}
		return ctx.Err()
	}
	return s
}

func (s *pairedSide) matchOrder(t testing.TB, order V3TestBrokerRouteOrder) {
	t.Helper()
	a := require.New(t)
	b := s.binding
	side := V3TestBrokerDial
	var l V3TestBrokerListener
	addr := netip.MustParseAddrPort("192.0.2.10:8540")
	if b.ch.Role == engine.V3TestListen {
		side = V3TestBrokerListen
		addr = netip.MustParseAddrPort("198.51.100.14:9261")
		l = testBrokerDispatch(t)
		l.dispatch.pool = newAdmission(initialBudgets())
		t.Cleanup(l.dispatch.pool.shutdown)
	}
	m := b.reusable(side)
	release, err := order.Prepare(b.a, b.ch, b.id)
	a.NoError(err)
	use, err := release.Take(b.a, b.ch, b.id)
	a.NoError(err)
	clear(use.RID[:])
	ticket, err := use.Path.Reserve(l, m.Role, b.id, m.Channel, m.Create, b.at())
	a.NoError(err)
	t.Cleanup(ticket.Retire)
	v := b.deliver(t, ticket, m, addr)
	s.path = v
	s.open = func(context.Context) (V3TestBrokerStream, error) {
		if !v.bound.used.CompareAndSwap(false, true) {
			return V3TestBrokerStream{}, ErrAssociation
		}
		w := &brokerStream{wire: stream{s.wire}, start: time.Now(), path: brokerPath(addr, true, v.bound.match)}
		return V3TestBrokerStream{stream: w, spent: new(atomic.Bool)}, nil
	}
}

func newPairedWire(t testing.TB, left, right brokerPeerFixture) (*pairedSide, *pairedSide) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return newPairedSide(t, left, right, dialer, c), newPairedSide(t, right, left, listener, s)
}

func (s *pairedSide) run() brokerResult {
	c, err := s.path.New(s.ctx, s.local.V3TestBrokerPeers, s.verify, s.open)
	if err != nil {
		_ = s.wire.Close()
	}
	return brokerResult{chat: c, err: err}
}

func (s *pairedSide) start() <-chan brokerResult {
	ch := make(chan brokerResult, 1)
	go func() { ch <- s.run() }()
	return ch
}

func exchangeNew(t testing.TB, d, l *pairedSide) (brokerResult, brokerResult) {
	t.Helper()
	server := l.start()
	x := d.run()
	y := <-server
	t.Cleanup(func() { x.chat.Interrupt(); y.chat.Interrupt() })
	return x, y
}

func (s *pairedSide) state(t *testing.T) *peerstate.Ledger {
	t.Helper()
	return localState(t, s.local.peers.owner)
}

func (s *pairedSide) idle(t testing.TB) {
	t.Helper()
	a := require.New(t)
	o := s.local.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	a.Empty(o.pending)
	a.Empty(o.held)
	a.Empty(s.local.peers.pending)
}

func TestBrokerNewChat(t *testing.T) {
	a := require.New(t)
	left, right := confirmedBrokerEndpoints(t)
	var old peerstate.Root
	defer clear(old[:])
	var prior V3TestBrokerChat
	for i := range 2 {
		d, l := newPairedWire(t, left, right)
		dBefore, lBefore := d.state(t), l.state(t)
		pins := [2]attest.PublicIdentity{left.pin(t).Identity, right.pin(t).Identity}
		for _, s := range []*pairedSide{d, l} {
			open := s.open
			s.open = func(ctx context.Context) (V3TestBrokerStream, error) {
				got, err := open(ctx)
				s.binding.grant.Close()
				return got, err
			}
		}
		x, y := exchangeNew(t, d, l)
		a.NoError(x.err)
		a.NoError(y.err)
		a.True(x.chat.SameSession(y.chat))
		a.False(x.chat.SameSession(prior))
		a.Equal(pins, [2]attest.PublicIdentity{left.pin(t).Identity, right.pin(t).Identity})
		id := peerstate.ID(x.chat.id)
		var root peerstate.Root
		for j, s := range []*pairedSide{d, l} {
			s.idle(t)
			a.Equal(int32(1), s.calls.Load())
			before := []*peerstate.Ledger{dBefore, lBefore}[j]
			after := s.state(t)
			a.Len(after.Sessions, len(before.Sessions)+1)
			for k, e := range before.Sessions {
				a.True(e.Session == after.Sessions[k].Session && e.Pool == after.Sessions[k].Pool)
			}
			v := after.Sessions[id]
			a.NotNil(v)
			a.Equal(peerstate.Active, v.State)
			a.EqualValues(1, v.Owner)
			a.True(v.DenyFallback)
			a.True(v.Generation == s.path.bound.match.origin.pair.before.Generation)
			a.True(v.Pool != (peerstate.Root{}) && v.Pool != old)
			if j == 0 {
				root = v.Pool
			} else {
				a.True(root == v.Pool)
			}
			r := after.Peers[v.Remote]
			a.True(r.Automatic(before.Peers[v.Remote].PairRevision))
			a.Zero(r.Markers)
			a.Equal(before.Peers[v.Remote].Attempts+1, r.Attempts)
			s.route.Close()
			_, err := s.path.New(s.ctx, s.local.V3TestBrokerPeers, s.verify, s.open)
			a.ErrorIs(err, ErrAssociation)
		}
		old = root
		clear(root[:])
		if i == 0 {
			prior = x.chat
		}
		brokerPairMessage(t, x.chat, y.chat)
		brokerPairMessage(t, y.chat, x.chat)
		left, right = right, left
	}
}

func (s *pairedSide) changeEpoch(ctx context.Context, id attest.PublicIdentity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Model an independent attempt on the underlying ledger, not a
	// nested action through this driver's fault-injection wrapper.
	var port ledgerPort = s.local.store.Ledger
	return port.Apply(&s.route.choice.pin, func(book *peerstate.Ledger) error {
		r := book.Peers[id]
		check, err := r.Arm(r.PairRevision)
		if err != nil {
			return err
		}
		_, _, err = r.Compare(check, peerstate.Generation{}, false)
		return err
	})
}

func TestBrokerNewRefusal(t *testing.T) {
	for _, what := range []string{"dial verifier", "listen verifier", "dial policy", "listen policy", "dial owner", "listen owner", "epoch", "swapped grant", "before admission"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			left, right := confirmedBrokerEndpoints(t)
			d, l := newPairedWire(t, left, right)
			dBefore, lBefore := d.state(t), l.state(t)
			s := d
			if what == "listen policy" || what == "listen owner" || what == "listen verifier" {
				s = l
			}
			orig := s.verify
			s.verify = func(ctx context.Context, c V3TestBrokerComparison) error {
				if err := orig(ctx, c); err != nil {
					return err
				}
				switch what {
				case "dial verifier", "listen verifier":
					return ErrVerification
				case "dial policy", "listen policy":
					s.route.Close()
				case "dial owner", "listen owner":
					s.local.peers.owner.book.mu.Lock()
					_ = s.local.peers.owner.book.invalidate(c.Candidate, nil)
					s.local.peers.owner.book.mu.Unlock()
				case "epoch":
					return s.changeEpoch(ctx, c.Candidate)
				}
				return nil
			}
			switch what {
			case "swapped grant":
				_, err := d.path.New(d.ctx, right.V3TestBrokerPeers, d.verify, d.open)
				a.ErrorIs(err, ErrAssociation)
				a.Zero(d.wire.writes.Load())
				d.route.Close()
			case "before admission":
				d.route.Close()
			}
			x, y := exchangeNew(t, d, l)
			a.Error(x.err)
			a.Error(y.err)
			if what == "dial verifier" {
				a.ErrorIs(x.err, ErrVerification)
			}
			if what == "listen verifier" {
				a.ErrorIs(y.err, ErrVerification)
			}
			if what == "before admission" || what == "swapped grant" {
				a.Zero(d.wire.writes.Load())
				a.Zero(d.calls.Load())
			}
			if s == d {
				a.Zero(l.calls.Load())
			}
			for i, side := range []*pairedSide{d, l} {
				side.idle(t)
				before := []*peerstate.Ledger{dBefore, lBefore}[i]
				after := side.state(t)
				a.Len(after.Sessions, len(before.Sessions))
				for id, r := range after.Peers {
					a.Equal(what == "epoch" && side == d, r.Blocked())
					a.Equal(before.Peers[id].Generation, r.Generation)
					a.Zero(r.Markers)
				}
			}
		})
	}
}

// The two local fallback preferences are independent. The match must
// also belong to this exact New attempt before either stream opens.
func TestBrokerNewSelectedPolicy(t *testing.T) {
	a := require.New(t)
	left, right := confirmedBrokerEndpoints(t)
	d, l := newPairedWire(t, left, right)
	binding := new(byte)
	_, err := d.path.pairedNew(d.ctx, d.local.V3TestBrokerPeers, d.verify, d.open, binding, false)
	a.ErrorIs(err, ErrAssociation)
	a.Zero(d.calls.Load())
	server := l.start()
	chat, err := d.path.pairedNew(d.ctx, d.local.V3TestBrokerPeers, d.verify, d.open, nil, false)
	defer chat.Interrupt()
	a.NoError(err)
	other := <-server
	defer other.chat.Interrupt()
	a.NoError(other.err)
	id := peerstate.ID(chat.id)
	a.False(d.state(t).Sessions[id].DenyFallback)
	a.True(l.state(t).Sessions[id].DenyFallback)
}
