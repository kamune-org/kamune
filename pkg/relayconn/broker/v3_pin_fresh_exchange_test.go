//go:build kamune_v3_integration

package broker

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
)

func (f pairFixtureV3) dialSource(t testing.TB) pinFreshDialV3 {
	t.Helper()
	policy, err := (v3AddressConfig{}).bind(f.l.service.local, nil)
	require.New(t).NoError(err)
	return pinFreshDialV3{policy: policy, socket: func(context.Context) (net.PacketConn, error) {
		return f.l.n.Listen("192.0.2.99:0")
	}}
}

func (f pairFixtureV3) dialChoice(t testing.TB) peer.V3TestBrokerDialChoice {
	t.Helper()
	target := pinTargetV3(t, f.l.service.local, engine.V3TestDial)
	target.Automatic = true
	c, err := f.dial.peers.SelectBrokerDial(t.Context(), f.listen.id, target)
	require.New(t).NoError(err)
	t.Cleanup(c.Close)
	return c
}

// A real conflicting dialer owns the first registration. An
// authenticated Busy must leave that registration alone. Release
// it and start a listener for the same contact during rediscovery.
func TestV3PinnedFreshDialBusy(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixtureV3(t, true, false)
	ctx := timedPairCtxV3(t)
	l, occupied := f.newContacts(t, false)
	loseChatV3(t, ctx, prior)
	occupied.start(t, ctx)
	a.NoError(occupied.await(ctx, occupied.h, true))
	c, d := f.dialChoice(t), f.dialSource(t)
	var s *pinStandingV3
	var wait peer.V3TestBrokerWait
	var ended time.Time
	var limit time.Time
	attempts := 0
	x, report, err := c.Dial(ctx, prior.hi.V3TestBrokerChat, false, occupied.check.verify,
		func(service context.Context, setup engine.V3TestBrokerSetup, bind peer.V3TestBrokerBind, consume peer.V3TestBrokerConsume) error {
			attempts++
			end, ok := service.Deadline()
			a.True(ok)
			if attempts == 2 {
				a.Equal(limit, end)
				a.GreaterOrEqual(time.Since(ended), 250*time.Millisecond)
				return d.connect(service, setup, bind, consume)
			}
			if attempts != 1 {
				return errV3Flight
			}
			limit = end
			err := d.connect(service, setup, bind, consume)
			ended = time.Now()
			a.Equal(peer.ErrBrokerTransient, err)
			a.True(statusV3(t, occupied.owner, occupied.h).lease.After(time.Now()))
			occupied.route.Close()
			a.NoError(<-occupied.h.settled)
			s = standingStartV3(t, ctx, l, l.check.verify)
			standingLeaseV3(t, ctx, l, 1)
			var startErr error
			wait, startErr = s.wait(ctx, prior.lo.V3TestBrokerChat, false)
			a.NoError(startErr)
			return err
		})
	a.NoError(err)
	t.Cleanup(x.Interrupt)
	a.Equal(peer.V3TestBrokerDialReport{Attempts: 2, Transient: 1, Attached: true}, report)
	y := standingResultV3(t, ctx, s)
	a.NoError(y.err)
	ok, err := wait.Attached(ctx)
	a.NoError(err)
	a.True(ok && x.SameSession(prior.hi.V3TestBrokerChat))
	newTrafficV3(t, ctx, x, y.chat)
}

// Silence after the first protected write cannot prove that no
// registration exists. Even cancellation must preserve uncertainty.
func TestV3PinnedFreshDialUncertain(t *testing.T) {
	a := require.New(t)
	f, prior := pairedFixtureV3(t, true, false)
	ctx, cancel := context.WithCancel(timedPairCtxV3(t))
	defer cancel()
	loseChatV3(t, ctx, prior)
	c, d := f.dialChoice(t), f.dialSource(t)
	addr := netip.MustParseAddrPort("192.0.2.99:7800")
	d.socket = func(context.Context) (net.PacketConn, error) { return f.l.n.Listen(addr.String()) }
	f.l.n.SetFilter(func(from, to netip.AddrPort, raw []byte) int {
		if to == addr && from == f.l.service.local && len(raw) >= v3Header && raw[5] == v3Record {
			cancel()
			return 0
		}
		return 1
	})
	x, report, err := c.Dial(ctx, prior.hi.V3TestBrokerChat, false, func(context.Context, peer.V3TestBrokerComparison) error {
		t.Error("uncertain registration reached verifier")
		return peer.ErrVerification
	}, d.connect)
	a.ErrorIs(err, errV3Uncertain)
	a.ErrorIs(err, context.Canceled)
	a.Zero(x)
	a.Equal(peer.V3TestBrokerDialReport{Attempts: 1}, report)
	again, err := f.l.n.Listen(addr.String())
	a.NoError(err)
	a.NoError(again.Close())
}

func TestV3PinnedFreshDialSilence(t *testing.T) {
	for _, what := range []string{"setup", "caller", "revoked"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				f, _, _ := registrationClockV3(t, nil)
				budget := 2 * v3SetupBudget
				if what == "caller" {
					budget = v3SetupBudget
				}
				ctx, cancel := context.WithTimeout(t.Context(), budget)
				defer cancel()
				d := f.dialSource(t)
				o := f.dial.store
				pin, err := o.Pins.Snapshot(ctx)
				a.NoError(err)
				target := pinTargetV3(t, f.l.service.local, engine.V3TestDial)
				target.Automatic = true
				pref, err := o.Ledger.SelectBrokerDial(ctx, o.Brokers, pin, target)
				a.NoError(err)
				start := time.Now()
				_, setup, err := o.Ledger.BeginBrokerTrial(ctx, pin, pref)
				a.NoError(err)
				defer setup.Cancel()
				f.l.n.SetFilter(func(from, to netip.AddrPort, _ []byte) int {
					if from.Addr() == netip.MustParseAddr("192.0.2.99") {
						return 0
					}
					return 1
				})
				if what == "revoked" {
					time.AfterFunc(time.Second, setup.Cancel)
				}
				err = d.connect(ctx, setup, func(engine.V3TestBrokerAuthority, engine.V3TestBrokerChannel, [32]byte) (peer.V3TestBrokerRouteOrder, error) {
					return peer.V3TestBrokerRouteOrder{}, errV3Association
				}, func(peer.V3TestBrokerPairPath, peer.V3TestBrokerOpen) error { return errV3Association })
				if what == "setup" {
					a.Equal(peer.ErrBrokerTransient, err)
				} else {
					a.Error(err)
					a.NotErrorIs(err, peer.ErrBrokerTransient)
				}
				if what == "revoked" {
					a.Equal(time.Second, time.Since(start))
				} else {
					a.Equal(v3SetupBudget, time.Since(start))
				}
			})
		})
	}
}

func TestV3PinnedFreshDialRefusals(t *testing.T) {
	a := require.New(t)
	for reason := byte(0); reason <= v3Unknown; reason++ {
		end := v3Terminal{request: v3Register, response: v3Refused, reason: reason, complete: true, cause: errV3Denied}
		a.Equal(reason >= v3Invalid && reason <= v3Quota, knownDialResultV3(end))
		a.Equal(reason == v3Busy || reason == v3Unavailable || reason == v3Capacity || reason == v3Quota,
			retryRegisterV3(v3HandleState{end: end}))
		end.request = v3Withdraw
		a.False(knownDialResultV3(end))
		a.False(retryRegisterV3(v3HandleState{end: end}))
	}
}
