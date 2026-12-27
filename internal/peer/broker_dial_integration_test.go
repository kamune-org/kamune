//go:build kamune_v3_integration

package peer

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func (b brokerDrop) freshDial(t testing.TB) V3TestBrokerDialChoice {
	t.Helper()
	target := b.d.binding.target
	target.Automatic = true
	r, err := b.d.local.SelectBrokerDial(b.d.ctx, b.l.local.id, target)
	require.New(t).NoError(err)
	t.Cleanup(r.Close)
	return r
}

func (d *pairedSide) freshGrant(t testing.TB, ctx context.Context, setup engine.V3TestBrokerSetup, serial byte) routeBinding {
	t.Helper()
	target := d.binding.target
	target.Automatic = true
	return grantBrokerSetup(t, ctx, setup, target, serial)
}

func (b brokerDrop) trial(t testing.TB, ctx context.Context, setup engine.V3TestBrokerSetup, bind V3TestBrokerBind, serial byte) V3TestBrokerRouteOrder {
	t.Helper()
	a := require.New(t)
	d := b.d
	o := d.local.peers.owner
	o.book.mu.Lock()
	held := o.held[b.dial.id]
	o.book.mu.Unlock()
	a.NotNil(held)
	a.Same(held, held.paired.reconnect.search.prepared)
	a.Len(d.local.peers.pending, 1)
	d.binding = d.freshGrant(t, ctx, setup, serial)
	g := d.binding
	order, err := bind(g.a, g.ch, g.id)
	a.NoError(err)
	a.NotNil(order.order.binding)
	a.Equal(ctx.Done(), order.order.canceled)
	cutoff, ok := ctx.Deadline()
	a.True(ok)
	a.Equal(cutoff, order.order.end)
	return order
}

func (b brokerDrop) freshWire(t testing.TB) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	b.d.wire, b.l.wire = &brokerPeerWire{Conn: c}, &brokerPeerWire{Conn: s}
}

func TestBrokerFreshDialSelection(t *testing.T) {
	a := require.New(t)
	b := losingBrokerChat(t)
	d, l := b.d, b.l
	target := d.binding.target
	_, err := d.local.SelectBrokerDial(d.ctx, l.local.id, target)
	a.ErrorIs(err, engine.ErrV3ServiceTrust)
	target.Automatic = true
	_, err = d.local.SelectBrokerDial(d.ctx, d.local.id, target)
	a.ErrorIs(err, ErrPeerKeyMismatch)
	_, err = l.local.SelectBrokerDial(l.ctx, d.local.id, target)
	a.ErrorIs(err, ErrRouting)
	target.Role = engine.V3TestListen
	_, err = d.local.SelectBrokerDial(d.ctx, l.local.id, target)
	a.ErrorIs(err, engine.ErrV3ServiceTrust)
	r := b.freshDial(t)
	for _, v := range []any{r, &r, r.choice, r.choice.route} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", v))
		a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
		raw, err := json.Marshal(v)
		a.NoError(err)
		a.Equal("\"[redacted]\"", string(raw))
	}
	calls := 0
	connect := func(context.Context, engine.V3TestBrokerSetup, V3TestBrokerBind, V3TestBrokerConsume) error {
		calls++
		return ErrState
	}
	_, _, err = r.Dial(d.ctx, b.listen, false, d.verify, connect)
	a.ErrorIs(err, peerstate.ErrOwner)
	_, _, err = r.Dial(t.Context(), b.dial, false, d.verify, connect)
	a.ErrorIs(err, ErrState)
	_, _, err = r.Dial(d.ctx, b.dial, false, nil, connect)
	a.ErrorIs(err, ErrState)
	_, _, err = r.Dial(d.ctx, b.dial, false, d.verify, nil)
	a.ErrorIs(err, ErrAssociation)
	for range maxBrokerSetups {
		d.local.peers.pending <- struct{}{}
	}
	_, _, err = r.Dial(d.ctx, b.dial, false, d.verify, connect)
	a.ErrorIs(err, ErrAdmission)
	for range maxBrokerSetups {
		<-d.local.peers.pending
	}
	copyChoice := r
	copyChoice.Close()
	_, _, err = r.Dial(d.ctx, b.dial, false, d.verify, connect)
	a.ErrorIs(err, ErrRouting)
	a.Zero(calls)
	d.idle(t)
	fresh := b.freshDial(t)
	_, report, err := fresh.Dial(d.ctx, b.dial, false, d.verify, connect)
	a.ErrorIs(err, ErrState)
	a.Equal(1, report.Attempts)
	_, _, err = fresh.Dial(d.ctx, b.dial, false, d.verify, connect)
	a.ErrorIs(err, peerstate.ErrOwner)
	a.Equal(1, calls)
	d.idle(t)
}

// Start with a transient setup and a path timeout, then a real Busy
// under the session keys. Drop signaling before each peer handshake.
// Verification may still finish after the one discovery deadline.
func TestBrokerFreshDialRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b := losingBrokerChat(t)
		d, l := b.d, b.l
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		d.ctx, l.ctx = ctx, ctx
		choice := b.freshDial(t)
		d.binding.grant.Close()
		standing := l.standing(t)
		wait, err := standing.Wait(ctx, b.listen, false)
		a.NoError(err)
		hold, err := l.local.peers.owner.begin(ctx, dialer, b.listen.id, false)
		a.NoError(err)
		var previous routeBinding
		var last V3TestBrokerRouteOrder
		var server <-chan brokerResult
		var start time.Time
		attempts := 0
		verify := func(ctx context.Context, v V3TestBrokerComparison) error {
			select {
			case <-d.binding.grant.Done():
			default:
				return ErrAssociation
			}
			if attempts == 4 {
				time.Sleep(2 * time.Second)
			}
			return d.verify(ctx, v)
		}
		x, report, err := choice.Dial(ctx, b.dial, false, verify, func(service context.Context, setup engine.V3TestBrokerSetup, bind V3TestBrokerBind, consume V3TestBrokerConsume) error {
			attempts++
			end, ok := service.Deadline()
			a.True(ok)
			a.Equal(wait.wait.end, end)
			if attempts > 1 {
				a.GreaterOrEqual(time.Since(start), 250*time.Millisecond)
				a.LessOrEqual(time.Since(start), 300*time.Millisecond)
			}
			start = time.Now()
			switch attempts {
			case 1:
				return ErrBrokerTransient
			case 2, 3:
			case 4:
				a.ErrorIs((<-server).err, peerstate.ErrBusy)
				a.NoError(hold.abandon())
				b.freshWire(t)
			default:
				return ErrState
			}
			order := b.trial(t, service, setup, bind, byte(10+attempts))
			g := d.binding
			defer g.grant.Close()
			if attempts > 2 {
				a.NotEqual(previous.ch.Socket, g.ch.Socket)
				a.NotEqual(previous.ch.Attempt, g.ch.Attempt)
				a.NotEqual(previous.ch.Channel, g.ch.Channel)
				a.True(previous.id == g.id)
				a.True(last.order.spent.Load())
				a.Error(last.order.watch().CheckAt(time.Now()))
				a.NotSame(last.order.binding, order.order.binding)
			}
			previous, last = g, order
			if attempts == 4 {
				time.Sleep(time.Until(end) - time.Second)
			}
			d.matchOrder(t, order)
			if attempts == 2 {
				return consume(d.path, func(context.Context) (V3TestBrokerStream, error) {
					return V3TestBrokerStream{}, ErrBrokerTransient
				})
			}
			l.matched(t, standing)
			server = l.serve(standing, l.open)
			return consume(d.path, d.open)
		})
		if err != nil {
			_ = d.wire.Close()
		}
		a.NoError(err)
		y := <-server
		t.Cleanup(func() { x.Interrupt(); y.chat.Interrupt() })
		a.NoError(y.err)
		a.Equal(V3TestBrokerDialReport{Attempts: 4, Busy: 1, Transient: 2, Attached: true}, report)
		a.True(time.Now().After(wait.wait.end))
		a.True(x.SameSession(y.chat) && x.SameSession(b.dial))
		ok, err := wait.Attached(ctx)
		a.NoError(err)
		a.True(ok)
		a.Equal(int32(2), d.calls.Load())
		a.Equal(int32(2), l.calls.Load())
		choice.Close()
		standing.Close()
		d.idle(t)
		l.idle(t)
		brokerPairMessage(t, x, y.chat)
		brokerPairMessage(t, y.chat, x)
	})
}

func TestBrokerFreshDialTerminal(t *testing.T) {
	for _, what := range []string{"uncertain", "mixed", "wrapped", "deadline", "protocol", "verification"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			b := losingBrokerChat(t)
			d, l := b.d, b.l
			c := b.freshDial(t)
			uncertain := errors.New("registration outcome unknown")
			count := 0
			verify := func(context.Context, V3TestBrokerComparison) error { return ErrBrokerTransient }
			var server <-chan brokerResult
			_, report, err := c.Dial(d.ctx, b.dial, false, verify, func(ctx context.Context, setup engine.V3TestBrokerSetup, bind V3TestBrokerBind, consume V3TestBrokerConsume) error {
				count++
				if count != 1 {
					return ErrState
				}
				switch what {
				case "uncertain":
					return uncertain
				case "mixed":
					return errors.Join(ErrBrokerTransient, uncertain)
				case "wrapped":
					return fmt.Errorf("unconfirmed: %w", ErrBrokerTransient)
				case "deadline":
					return context.DeadlineExceeded
				case "protocol":
					return ErrAssociation
				}
				order := b.trial(t, ctx, setup, bind, 11)
				defer d.binding.grant.Close()
				d.matchOrder(t, order)
				standing := l.standing(t)
				l.matched(t, standing)
				server = l.serve(standing, l.open)
				return consume(d.path, d.open)
			})
			a.Error(err)
			if what == "uncertain" || what == "mixed" {
				a.ErrorIs(err, uncertain)
			}
			if server != nil {
				a.Error((<-server).err)
				a.ErrorIs(err, ErrVerification)
				l.idle(t)
			}
			a.Equal(1, count)
			a.Equal(V3TestBrokerDialReport{Attempts: 1}, report)
			d.idle(t)
		})
	}
}

func BenchmarkBrokerFreshDialSelection(b *testing.B) {
	a := require.New(b)
	local, remote := brokerPeerWithPairing(b, true), brokerPeerWithPairing(b, true)
	pos, err := pairOrder(local.id, remote.id)
	a.NoError(err)
	if pos == pairLo {
		local, remote = remote, local
	}
	installPairs(b, local, remote, true)
	service := routeGrant(b, local, engine.V3TestDial, 29)
	service.grant.Close()
	target := service.target
	target.Automatic = true
	b.ReportAllocs()
	for b.Loop() {
		c, err := local.SelectBrokerDial(b.Context(), remote.id, target)
		if err != nil {
			b.Fatal(err)
		}
		c.Close()
	}
}
