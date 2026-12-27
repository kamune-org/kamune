//go:build kamune_v3_integration

package peer

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
)

type brokerDrop struct {
	d, l         *pairedSide
	dial, listen V3TestBrokerChat
}

// Intentionally start New in the opposite direction. Break only the
// carrier so both owners observe a real I/O failure on their own record.
func losingBrokerChat(t *testing.T) brokerDrop {
	t.Helper()
	a := require.New(t)
	lo, hi := confirmedBrokerEndpoints(t)
	pos, err := pairOrder(lo.id, hi.id)
	a.NoError(err)
	if pos == pairHi {
		lo, hi = hi, lo
	}
	oldDial, oldListen := newPairedWire(t, lo, hi)
	x, y := exchangeNew(t, oldDial, oldListen)
	a.NoError(x.err)
	a.NoError(y.err)
	a.NoError(oldDial.wire.Close())
	for _, c := range []V3TestBrokerChat{x.chat, y.chat} {
		_, err := c.Next()
		a.Error(err)
		cause, err := c.r.dropCause()
		a.NoError(err)
		a.Equal(searchTransport, cause)
	}
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return brokerDrop{
		d:      pendingPairedSide(t, hi, lo, dialer, c),
		l:      pendingPairedSide(t, lo, hi, listener, s),
		listen: x.chat, dial: y.chat,
	}
}

func (s *pairedSide) standing(t *testing.T) V3TestBrokerStanding {
	t.Helper()
	l, err := s.route.Standing(s.ctx, s.local.V3TestBrokerPeers)
	require.New(t).NoError(err)
	t.Cleanup(l.Close)
	return l
}

func (s *pairedSide) matched(t *testing.T, l V3TestBrokerStanding) {
	t.Helper()
	order, err := l.Order(s.route)
	require.New(t).NoError(err)
	s.matchOrder(t, order)
}

func (s *pairedSide) serve(l V3TestBrokerStanding, open V3TestBrokerOpen) <-chan brokerResult {
	done := make(chan brokerResult, 1)
	go func() {
		c, err := l.Accept(s.path, s.verify, open)
		if err != nil {
			_ = s.wire.Close()
		}
		done <- brokerResult{chat: c, err: err}
	}()
	return done
}

func (s *pairedSide) afterSignalLoss(ctx context.Context) (V3TestBrokerStream, error) {
	w, err := s.open(ctx)
	s.binding.grant.Close()
	return w, err
}

func (b brokerDrop) start(register V3TestBrokerRegisterDial) (V3TestBrokerChat, V3TestBrokerRetry, error) {
	s := b.d
	return s.route.DialInterrupted(s.ctx, s.local.V3TestBrokerPeers, b.dial, false, s.verify, register)
}

func TestBrokerReconnectPrior(t *testing.T) {
	a := require.New(t)
	b := losingBrokerChat(t)
	d, l := b.d, b.l
	id := peerstate.ID(b.dial.id)
	before := d.state(t).Sessions[id]
	standing := l.standing(t)
	l.matched(t, standing)
	wait, err := standing.Wait(l.ctx, b.listen, false)
	a.NoError(err)
	l.idle(t)
	_, err = standing.Wait(l.ctx, b.listen, false)
	a.ErrorIs(err, peerstate.ErrOwner)
	_, err = l.path.New(l.ctx, l.local.V3TestBrokerPeers, l.verify, l.open)
	a.ErrorIs(err, ErrAssociation)
	server := l.serve(standing, l.afterSignalLoss)
	x, status, err := b.start(func(ctx context.Context, order V3TestBrokerRouteOrder) (V3TestBrokerPairPath, V3TestBrokerOpen, error) {
		o := d.local.peers.owner
		o.book.mu.Lock()
		held := o.held[b.dial.id]
		o.book.mu.Unlock()
		a.NotNil(held)
		a.Same(held, held.paired.reconnect.search.prepared)
		a.Equal(ctx.Done(), order.order.canceled)
		end, _ := ctx.Deadline()
		a.Equal(end, order.order.end)
		d.matchOrder(t, order)
		_, err := d.path.New(ctx, d.local.V3TestBrokerPeers, d.verify, d.open)
		a.ErrorIs(err, ErrAssociation)
		return d.path, d.afterSignalLoss, nil
	})
	if err != nil {
		_ = d.wire.Close()
	}
	y := <-server
	t.Cleanup(func() { x.Interrupt(); y.chat.Interrupt() })
	a.NoError(errors.Join(err, y.err))
	a.Equal(V3TestBrokerRetry{Attached: true}, status)
	a.True(x.SameSession(y.chat) && x.SameSession(b.dial))
	ok, err := wait.Attached(l.ctx)
	a.NoError(err)
	a.True(ok)
	standing.Close()
	for _, s := range []*pairedSide{d, l} {
		s.idle(t)
		s.route.Close()
		a.Equal(int32(1), s.calls.Load())
		now := s.state(t).Sessions[id]
		a.Equal(peerstate.Active, now.State)
		a.Greater(now.Owner, before.Owner)
		a.True(now.DenyFallback)
		a.True(now.Pool != before.Pool && now.Pool != (peerstate.Root{}))
	}
	a.True(d.state(t).Sessions[id].Pool == l.state(t).Sessions[id].Pool)
	brokerPairMessage(t, x, y.chat)
	brokerPairMessage(t, y.chat, x)
}

func TestBrokerReconnectStandingNew(t *testing.T) {
	a := require.New(t)
	b := losingBrokerChat(t)
	s := b.l.standing(t)
	wait, err := s.Wait(b.l.ctx, b.listen, true)
	a.NoError(err)
	b.l.matched(t, s)
	server := b.l.serve(s, b.l.open)
	order, err := b.d.route.Order(b.d.ctx)
	a.NoError(err)
	b.d.matchOrder(t, order)
	x := b.d.run()
	y := <-server
	t.Cleanup(func() { x.chat.Interrupt(); y.chat.Interrupt() })
	a.NoError(errors.Join(x.err, y.err))
	a.True(x.chat.SameSession(y.chat))
	a.False(x.chat.SameSession(b.dial))
	select {
	case <-wait.wait.done:
		t.Fatal("an unrelated New resolved the prior search")
	default:
	}
	s.Close()
	ok, err := wait.Attached(b.l.ctx)
	a.NoError(err)
	a.False(ok)
	brokerPairMessage(t, x.chat, y.chat)
}

func TestBrokerReconnectBudget(t *testing.T) {
	for _, what := range []string{"before open", "during open", "after ServerHello"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				b := losingBrokerChat(t)
				d, l := b.d, b.l
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
				defer cancel()
				d.ctx, l.ctx = ctx, ctx
				standing := l.standing(t)
				wait, err := standing.Wait(ctx, b.listen, false)
				a.NoError(err)
				var server <-chan brokerResult
				var serviceDone <-chan struct{}
				var opened bool
				base := d.verify
				d.verify = func(ctx context.Context, v V3TestBrokerComparison) error {
					time.Sleep(2 * time.Second)
					return base(ctx, v)
				}
				start := time.Now()
				x, status, err := b.start(func(ctx context.Context, order V3TestBrokerRouteOrder) (V3TestBrokerPairPath, V3TestBrokerOpen, error) {
					serviceDone = ctx.Done()
					cutoff, ok := ctx.Deadline()
					a.True(ok)
					a.Equal(start.Add(stableBudget), cutoff)
					a.Equal(cutoff, order.order.end)
					a.Equal(cutoff, wait.wait.end)
					if what == "after ServerHello" {
						time.Sleep(stableBudget - time.Second)
						l.matched(t, standing)
						server = l.serve(standing, l.open)
					}
					d.matchOrder(t, order)
					if what == "before open" {
						time.Sleep(stableBudget)
					}
					return d.path, func(ctx context.Context) (V3TestBrokerStream, error) {
						opened = true
						w, err := d.open(ctx)
						if what == "during open" {
							time.Sleep(stableBudget)
						}
						return w, err
					}, nil
				})
				select {
				case <-serviceDone:
				default:
					t.Fatal("leaked discovery context")
				}
				a.NoError(ctx.Err())
				a.Equal(what != "before open", opened)
				if what == "after ServerHello" {
					y := <-server
					t.Cleanup(func() { x.Interrupt(); y.chat.Interrupt() })
					a.NoError(errors.Join(err, y.err))
					a.True(status.Attached)
					a.True(x.SameSession(y.chat) && x.SameSession(b.dial))
					a.True(time.Now().After(wait.wait.end))
					brokerPairMessage(t, x, y.chat)
				} else {
					a.ErrorIs(err, context.DeadlineExceeded)
					a.Zero(status)
					a.Zero(d.calls.Load())
					a.Zero(d.wire.writes.Load())
				}
				ok, err := wait.Attached(ctx)
				a.NoError(err)
				a.Equal(status.Attached, ok)
				d.idle(t)
				l.idle(t)
			})
		})
	}
}

func TestBrokerReconnectRejectBeforeDispatch(t *testing.T) {
	for _, what := range []string{"wrong watch", "unbound order", "foreign peer", "service", "dropped epoch", "disabled", "nil open", "target", "registration error", "admission"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			b := losingBrokerChat(t)
			d := b.d
			if what == "admission" {
				for range maxBrokerSetups {
					d.local.peers.pending <- struct{}{}
				}
			}
			var issued V3TestBrokerRouteOrder
			var dispatched bool
			_, status, err := b.start(func(ctx context.Context, order V3TestBrokerRouteOrder) (V3TestBrokerPairPath, V3TestBrokerOpen, error) {
				issued = order
				if what == "registration error" {
					return V3TestBrokerPairPath{}, nil, context.DeadlineExceeded
				}
				if what == "unbound order" {
					var err error
					order, err = d.route.Order(ctx)
					a.NoError(err)
				}
				d.matchOrder(t, order)
				p := d.path.bound
				switch what {
				case "wrong watch":
					p.ticket.watch.canceled = make(chan struct{})
				case "foreign peer":
					p.ticket.origin.owner = b.l.local.peers.mark
					p.match.origin = p.ticket.origin
				case "service":
					p.ticket.origin.pair.service[0]++
					p.match.origin = p.ticket.origin
				case "target":
					p.target = netip.AddrPortFrom(p.target.Addr(), 0)
				case "dropped epoch":
					a.NoError(d.changeEpoch(ctx, b.l.local.id))
				case "disabled":
					d.route.Close()
				case "nil open":
					return d.path, nil, nil
				}
				return d.path, func(context.Context) (V3TestBrokerStream, error) {
					dispatched = true
					return V3TestBrokerStream{}, ErrState
				}, nil
			})
			a.Error(err)
			a.Zero(status)
			if what == "admission" {
				a.ErrorIs(err, ErrAdmission)
				a.Nil(issued.order)
				for range maxBrokerSetups {
					<-d.local.peers.pending
				}
			} else {
				a.True(issued.order.spent.Load())
				_, err = issued.Prepare(d.binding.a, d.binding.ch, d.binding.id)
				a.ErrorIs(err, ErrRouting)
			}
			a.False(dispatched)
			a.Zero(d.wire.writes.Load())
			a.Zero(d.calls.Load())
			d.idle(t)
			a.Equal(peerstate.Detached, d.state(t).Sessions[peerstate.ID(b.dial.id)].State)
		})
	}
}

func TestBrokerReconnectExactSelection(t *testing.T) {
	a := require.New(t)
	b := losingBrokerChat(t)
	l, d := b.l, b.d
	standing := l.standing(t)
	_, err := l.route.Standing(l.ctx, d.local.V3TestBrokerPeers)
	a.ErrorIs(err, ErrAssociation)
	_, err = d.route.Standing(l.ctx, d.local.V3TestBrokerPeers)
	a.ErrorIs(err, ErrRouting)
	fresh := l.binding.selectFor(t, l.local, d.local.id)
	_, err = standing.Order(fresh)
	a.ErrorIs(err, ErrAssociation)
	other := l.standing(t)
	l.matched(t, standing)
	_, err = other.Accept(l.path, l.verify, l.open)
	a.ErrorIs(err, ErrAssociation)
	a.False(l.path.bound.peerClaim.Load())
	l.idle(t)
	_, err = standing.Wait(l.ctx, b.dial, false)
	a.ErrorIs(err, peerstate.ErrOwner)
	grant := routeGrant(t, d.local, engine.V3TestListen, 19)
	wrongRole := grant.selectFor(t, d.local, l.local.id)
	bad, err := wrongRole.Standing(d.ctx, d.local.V3TestBrokerPeers)
	a.NoError(err)
	defer bad.Close()
	_, err = bad.Wait(d.ctx, b.dial, false)
	a.ErrorIs(err, ErrRouting)
	wait, err := standing.Wait(l.ctx, b.listen, false)
	a.NoError(err)
	for _, v := range []any{standing, &standing, wait, &wait, l.path} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", v))
		a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
		raw, err := json.Marshal(v)
		a.NoError(err)
		a.Equal("\"[redacted]\"", string(raw))
	}
	other.Close()
	l.route.Close()
	ok, err := wait.Attached(l.ctx)
	a.NoError(err)
	a.False(ok)
	_, err = standing.Accept(l.path, l.verify, l.open)
	a.Error(err)
	a.Zero(l.wire.writes.Load())
	a.Zero(l.calls.Load())
	l.idle(t)
	// A rejected noncanonical selection did not spend this drop.
	var called bool
	_, _, err = b.start(func(context.Context, V3TestBrokerRouteOrder) (V3TestBrokerPairPath, V3TestBrokerOpen, error) {
		called = true
		return V3TestBrokerPairPath{}, nil, ErrState
	})
	a.ErrorIs(err, ErrState)
	a.True(called)
	d.idle(t)
}

func TestBrokerReconnectCancelRegistration(t *testing.T) {
	for _, what := range []string{"caller", "owner", "policy", "epoch"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			b := losingBrokerChat(t)
			d := b.d
			ctx, cancel := context.WithCancel(d.ctx)
			defer cancel()
			d.ctx = ctx
			started := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				_, _, err := b.start(func(ctx context.Context, order V3TestBrokerRouteOrder) (V3TestBrokerPairPath, V3TestBrokerOpen, error) {
					close(started)
					<-ctx.Done()
					return V3TestBrokerPairPath{}, nil, ctx.Err()
				})
				done <- err
			}()
			select {
			case <-started:
			case <-b.l.ctx.Done():
				t.Fatal("did not enter registration")
			}
			switch what {
			case "caller":
				cancel()
			case "owner":
				a.NoError(d.local.Close())
			case "policy":
				d.route.Close()
			case "epoch":
				a.NoError(d.changeEpoch(ctx, b.l.local.id))
			}
			select {
			case err := <-done:
				a.ErrorIs(err, context.Canceled)
			case <-b.l.ctx.Done():
				t.Fatal("registration outlived authorization")
			}
			d.idle(t)
			a.Zero(d.calls.Load())
		})
	}
}

func BenchmarkBrokerStandingOrder(b *testing.B) {
	local, remote := brokerPeerWithPairing(b, true), brokerPeerWithPairing(b, true)
	installPairs(b, local, remote, true)
	service := routeGrant(b, local, engine.V3TestListen, 29)
	route := service.selectFor(b, local, remote.id)
	ctx, cancel := context.WithTimeout(b.Context(), time.Hour)
	defer cancel()
	l, err := route.Standing(ctx, local.V3TestBrokerPeers)
	require.New(b).NoError(err)
	defer l.Close()
	b.ReportAllocs()
	for b.Loop() {
		order, err := l.Order(route)
		if err != nil {
			b.Fatal(err)
		}
		release, err := order.Prepare(service.a, service.ch, service.id)
		if err != nil {
			b.Fatal(err)
		}
		release.Discard()
	}
}

func TestBrokerReconnectStandingRebind(t *testing.T) {
	a := require.New(t)
	b := losingBrokerChat(t)
	l, d := b.l, b.d
	local := l.local.V3TestBrokerPeers
	standing := l.standing(t)
	wait, err := standing.Wait(l.ctx, b.listen, false)
	a.NoError(err)
	original := wait.wait.end
	previous := l.binding
	never, err := standing.Order(l.route)
	a.NoError(err)
	loss, err := previous.a.SignalLoss(previous.ch, previous.id)
	a.NoError(err)
	previous.grant.Close()
	rebind, err := l.route.PrepareRestore(l.ctx, local, loss)
	a.NoError(err)
	next := previous.replaceChannel(t, l.ctx, loss)
	current, err := rebind.Rebind(l.ctx, local, next.a, next.ch, next.id)
	a.NoError(err)
	t.Cleanup(current.Close)
	_, err = never.Prepare(next.a, next.ch, next.id)
	a.ErrorIs(err, engine.ErrV3Grant)
	_, err = standing.Order(l.route)
	a.ErrorIs(err, engine.ErrV3Grant)
	for _, change := range []func(*brokerRouteChoice){
		func(c *brokerRouteChoice) { c.role = engine.V3TestDial },
		func(c *brokerRouteChoice) { c.pin.Number++ },
		func(c *brokerRouteChoice) { c.ownerDone = make(chan struct{}) },
		func(c *brokerRouteChoice) { c.deployment = d.local.id },
		func(c *brokerRouteChoice) { c.peers = d.local.peers },
		func(c *brokerRouteChoice) { c.pair = engine.V3TestBrokerPair{} },
	} {
		copy := *current.choice
		change(&copy)
		_, err := standing.Order(V3TestBrokerRoute{choice: &copy})
		a.ErrorIs(err, ErrAssociation)
	}
	l.route, l.binding = current, next
	l.matched(t, standing)
	server := l.serve(standing, l.open)
	x, status, err := b.start(func(ctx context.Context, order V3TestBrokerRouteOrder) (V3TestBrokerPairPath, V3TestBrokerOpen, error) {
		d.matchOrder(t, order)
		return d.path, d.open, nil
	})
	if err != nil {
		_ = d.wire.Close()
	}
	y := <-server
	t.Cleanup(func() { x.Interrupt(); y.chat.Interrupt() })
	a.NoError(errors.Join(err, y.err))
	a.True(status.Attached)
	a.True(x.SameSession(y.chat) && x.SameSession(b.dial))
	ok, err := wait.Attached(l.ctx)
	a.NoError(err)
	a.True(ok)
	a.Equal(original, wait.wait.end)
	order, err := standing.Order(l.route)
	a.NoError(err)
	a.NoError(l.changeEpoch(l.ctx, d.local.id))
	_, err = order.Prepare(next.a, next.ch, next.id)
	a.ErrorIs(err, peerstate.ErrStale)
}
