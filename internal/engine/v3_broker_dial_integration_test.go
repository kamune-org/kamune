//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
)

type trialFixtureV3 struct {
	brokerPairV3
	pref V3TestBrokerPreference
	ctx  context.Context
}

func brokerDialFixtureV3(t testing.TB) trialFixtureV3 {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	t.Cleanup(cancel)
	return storedDialV3(t, pairForBrokerV3(t, brokerOwnerV3(t)), ctx)
}

func (p trialFixtureV3) begin(t testing.TB) (V3TestBrokerTrial, V3TestBrokerSetup) {
	t.Helper()
	q, setup, err := p.Ledger.BeginBrokerTrial(p.ctx, p.pin, p.pref)
	require.New(t).NoError(err)
	return q, setup
}

func (p trialFixtureV3) activate(t testing.TB, setup V3TestBrokerSetup, serial byte) activeBrokerV3 {
	t.Helper()
	a := require.New(t)
	path := p.live.channel.V3TestBrokerAttempt
	path.Role, path.Attempt[0], path.Socket = V3TestDial, serial, uint64(serial)
	lost := make(chan struct{})
	c, ch := brokerTestProof(t, setup, path, lost, p.live.channel.Identity)
	ch.Channel[0] = serial
	g, err := c.Ready(ch)
	a.NoError(err)
	a.ErrorIs(c.exchange.WireContext().Err(), context.Canceled)
	auth, service, err := g.Activate(p.ctx, ch)
	a.NoError(err)
	return activeBrokerV3{auth, g, ch, service, lost}
}

func (p trialFixtureV3) bind(trial V3TestBrokerTrial, b activeBrokerV3) (V3TestBrokerPair, error) {
	return p.Ledger.BindBrokerTrial(p.ctx, p.pin, p.pref, trial, b.owner, b.channel, b.service)
}

func TestV3BrokerDialSelection(t *testing.T) {
	a := require.New(t)
	p := brokerDialFixtureV3(t)
	other := brokerDialFixtureV3(t)
	live, err := p.Ledger.CaptureBrokerPair(p.ctx, p.pin, V3TestBrokerTarget{
		Role: V3TestListen, Address: p.target.Address, Installation: p.target.Installation,
	}, p.live.owner, p.live.channel, p.live.service)
	a.NoError(err)
	deployment, pair, epoch := p.pref.Selection()
	a.True(deployment == p.live.channel.Identity)
	a.True(epoch == live.Done() && pair == live.epoch.before)
	p.live.grant.Close()
	a.False(servicePathLost(epoch))
	test := func(modify func(*V3TestBrokerTarget)) {
		t.Helper()
		target := p.target
		modify(&target)
		v, err := p.Ledger.SelectBrokerDial(p.ctx, p.Brokers, p.pin, target)
		a.Error(err)
		a.Zero(v)
	}
	test(func(v *V3TestBrokerTarget) { v.Role = V3TestListen })
	test(func(v *V3TestBrokerTarget) { v.Automatic = false })
	test(func(v *V3TestBrokerTarget) { v.Installation[0]++ })
	unknown, err := serviceaddr.Parse("udp://192.0.2.9:9000", serviceaddr.Broker, serviceaddr.Manual)
	a.NoError(err)
	test(func(v *V3TestBrokerTarget) { v.Address = unknown })
	view, err := p.Brokers.store.servicePin(p.ctx, p.target.Installation, unknown.Key())
	a.NoError(err)
	a.False(view.Associated())
	a.True(view.Identity() == deployment && view.Number() != 0)
	constrained, err := serviceaddr.Parse(p.target.Address.String()+"?dp=d1-"+strings.Repeat("a", 52), serviceaddr.Broker, serviceaddr.Manual)
	a.NoError(err)
	test(func(v *V3TestBrokerTarget) { v.Address = constrained })
	_, err = p.Ledger.SelectBrokerDial(p.ctx, other.Brokers, p.pin, p.target)
	a.ErrorIs(err, ErrV3Grant)
	_, err = p.Ledger.SelectBrokerDial(p.ctx, p.Brokers, other.pin, p.target)
	a.ErrorIs(err, peerpin.ErrChanged)
	_, err = p.Ledger.SelectBrokerDial(p.ctx, p.Brokers, peerpin.Revision{}, p.target)
	a.ErrorIs(err, peerpin.ErrChanged)
	_, _, err = p.Ledger.BeginBrokerTrial(t.Context(), p.pin, p.pref)
	a.ErrorIs(err, ErrV3Grant)
	_, _, err = p.Ledger.BeginBrokerTrial(p.ctx, p.pin, other.pref)
	a.ErrorIs(err, ErrV3Grant)
	a.Empty(p.Brokers.store.trust.pending)
}

func TestV3BrokerResumeOrigin(t *testing.T) {
	a := require.New(t)
	p := brokerDialFixtureV3(t)
	origin := p.live.owner.Origin()
	other := brokerDialFixtureV3(t)
	p.live.grant.Close()
	for _, listen := range []bool{true, false} {
		pref, err := p.Ledger.SelectBrokerResume(p.ctx, p.Brokers, p.pin, origin, listen)
		a.NoError(err)
		a.Equal(listen, pref.choice.target.operation == v3Listen)
		a.True(pref.choice.current == p.pref.choice.current)
		_, err = p.Ledger.SelectBrokerResume(p.ctx, p.Brokers, p.pin, other.live.owner.Origin(), listen)
		a.ErrorIs(err, ErrV3ServiceTrust)
	}
	origin.current = v3ServiceRevision{}
	_, err := p.Ledger.SelectBrokerResume(p.ctx, p.Brokers, p.pin, origin, true)
	a.ErrorIs(err, ErrV3ServiceTrust)
	a.Empty(p.Brokers.store.trust.pending)
}

func TestV3BrokerDialTrialOnce(t *testing.T) {
	a := require.New(t)
	p := brokerDialFixtureV3(t)
	first, setup := p.begin(t)
	defer setup.Cancel()
	x := p.activate(t, setup, 2)
	defer x.grant.Close()
	q, next := p.begin(t)
	defer next.Cancel()
	y := p.activate(t, next, 3)
	defer y.grant.Close()
	a.NotSame(setup.ticket, next.ticket)
	a.True(x.owner.active.setup == setup.ticket && y.owner.active.setup == next.ticket)
	a.True(x.channel.Identity == y.channel.Identity && x.service == y.service)
	a.NotEqual(x.channel.Socket, y.channel.Socket)
	a.NotEqual(x.channel.Channel, y.channel.Channel)
	a.NotEqual(x.channel.Attempt, y.channel.Attempt)
	_, err := p.Ledger.CaptureBrokerPair(p.ctx, p.pin, p.target, x.owner, x.channel, x.service)
	a.ErrorIs(err, ErrV3Grant)
	_, err = x.owner.SignalLoss(x.channel, x.service)
	a.ErrorIs(err, ErrV3Grant)
	_, err = p.bind(first, y)
	a.ErrorIs(err, ErrV3Grant)
	_, err = p.bind(first, x)
	a.ErrorIs(err, ErrV3Grant)
	var group sync.WaitGroup
	results := make(chan V3TestBrokerPair, 16)
	for range cap(results) {
		group.Go(func() {
			r, err := p.bind(q, y)
			if err == nil {
				results <- r
			}
		})
	}
	group.Wait()
	a.Len(results, 1)
	paired := <-results
	_, err = paired.Decide(y.owner, y.channel, y.service)
	a.NoError(err)
	_, err = paired.Decide(x.owner, x.channel, x.service)
	a.ErrorIs(err, ErrV3Grant)
	a.Empty(p.Brokers.store.trust.pending)
	for _, value := range []any{q, &q, p.pref, &p.pref, q.trial, p.pref.choice, q.trial.limit} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", value))
		a.Equal("[redacted]", slog.AnyValue(value).Resolve().String())
		raw, err := json.Marshal(value)
		a.NoError(err)
		a.Equal("\"[redacted]\"", string(raw))
	}
}

func TestV3BrokerDialStale(t *testing.T) {
	for _, what := range []string{"context", "caller", "wrong preference", "same target", "other store", "other pin", "other deployment", "other service", "channel", "inactive", "socket", "replacement", "replaced back", "unresolved", "suspended", "other grant"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			p := brokerDialFixtureV3(t)
			original := p
			ctx, cancel := context.WithCancel(p.ctx)
			defer cancel()
			p.ctx = ctx
			q, setup := p.begin(t)
			defer setup.Cancel()
			live := p.activate(t, setup, 2)
			defer live.grant.Close()
			attempt := live
			var err error
			switch what {
			case "context":
				p.ctx = original.ctx
			case "caller":
				cancel()
			case "wrong preference":
				p.pref = V3TestBrokerPreference{}
			case "same target":
				p.pref, err = p.Ledger.SelectBrokerDial(p.ctx, p.Brokers, p.pin, p.target)
				a.NoError(err)
			case "other store":
				p.Ledger = brokerDialFixtureV3(t).Ledger
			case "other pin":
				p.pin.Number++
			case "other deployment":
				attempt.channel.Identity = syntheticV3Peer(t, 94)
			case "other service":
				attempt.service[2]++
			case "channel":
				attempt.channel.Channel[0]++
			case "inactive":
				live.grant.Close()
			case "socket":
				close(live.lost)
			case "replacement", "replaced back":
				before := live.owner.active.current
				current := serviceEditV3(t, p.Brokers.store, before, servicepin.Replace, syntheticV3Peer(t, 41))
				if what == "replaced back" {
					serviceEditV3(t, p.Brokers.store, current, servicepin.Replace, before.Identity())
				}
				_, _, err := p.Ledger.BeginBrokerTrial(p.ctx, p.pin, p.pref)
				a.ErrorIs(err, ErrV3ServiceTrust)
			case "unresolved", "suspended":
				a.NoError(p.block(what == "unresolved"))
				_, _, err = p.Ledger.BeginBrokerTrial(p.ctx, p.pin, p.pref)
				a.ErrorIs(err, peerstate.ErrStale)
			case "other grant":
				unrelated, err := p.Brokers.Begin(p.ctx, p.target, p.live.channel.Identity)
				a.NoError(err)
				attempt = p.activate(t, unrelated, 3)
				defer attempt.grant.Close()
				a.NoError(attempt.check())
				_, err = p.Ledger.CaptureBrokerPair(p.ctx, p.pin, p.target, attempt.owner, attempt.channel, attempt.service)
				a.NoError(err)
			}
			got, err := p.bind(q, attempt)
			a.Error(err)
			a.Zero(got)
			_, err = original.bind(q, live)
			a.ErrorIs(err, ErrV3Grant)
		})
	}
}

func (p trialFixtureV3) block(orphan bool) error {
	return p.edit(func(r *peerstate.Relationship) error {
		marker, err := r.Arm(r.PairRevision)
		if err != nil {
			return err
		}
		if orphan {
			return r.Lose(marker)
		}
		_, _, err = r.Compare(marker, peerstate.Generation{}, false)
		return err
	})
}

func TestV3BrokerDialDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		p := brokerDialFixtureV3(t)
		_, setup := p.begin(t)
		defer setup.Cancel()
		route := p.live.channel.V3TestBrokerAttempt
		route.Role = V3TestDial
		route.Socket, route.Attempt[0] = 3, 3
		x, err := setup.Claim(route, make(chan struct{}))
		a.NoError(err)
		deadline, ok := x.WireContext().Deadline()
		a.True(ok)
		start := time.Now()
		a.Equal(start.Add(10*time.Second), deadline)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		a.True(servicePathLost(x.Done()))
		a.Empty(p.Brokers.store.trust.pending)
		time.Sleep(105 * time.Second)
		trial, setup := p.begin(t)
		defer setup.Cancel()
		b := p.activate(t, setup, 4)
		defer b.grant.Close()
		_, second := p.begin(t)
		defer second.Cancel()
		route.Socket, route.Attempt[0] = 5, 5
		exchange, err := second.Claim(route, make(chan struct{}))
		a.NoError(err)
		end, ok := exchange.WireContext().Deadline()
		a.True(ok)
		a.Equal(start.Add(120*time.Second), end)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		a.True(servicePathLost(exchange.Done()))
		a.NoError(b.check())
		_, err = p.bind(trial, b)
		a.ErrorIs(err, context.DeadlineExceeded)
		_, _, err = p.Ledger.BeginBrokerTrial(p.ctx, p.pin, p.pref)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Empty(p.Brokers.store.trust.pending)
	})
}

func TestV3BrokerDialCapacity(t *testing.T) {
	a := require.New(t)
	p := brokerDialFixtureV3(t)
	s := p.Brokers.store
	pending := make([]V3TestBrokerSetup, v3RequestLimit)
	for i := range pending {
		_, pending[i] = p.begin(t)
	}
	a.Len(s.trust.pending, v3RequestLimit)
	pref, err := p.Ledger.SelectBrokerDial(p.ctx, p.Brokers, p.pin, p.target)
	a.NoError(err)
	_, _, err = p.Ledger.BeginBrokerTrial(p.ctx, p.pin, pref)
	a.ErrorIs(err, ErrV3RequestLimit)
	a.Len(s.trust.pending, v3RequestLimit)
	pending[0].Cancel()
	q, setup := p.begin(t)
	before := p.live.owner.active.current
	pending[0].Cancel()
	b := p.activate(t, setup, 7)
	defer b.grant.Close()
	_, err = p.bind(q, b)
	a.NoError(err)
	a.True(b.owner.active.current == before)
	for _, v := range pending {
		v.Cancel()
	}
	a.Empty(s.trust.pending)
	a.NoError(p.live.check())
}

func TestV3BrokerDialInvalidatedTrial(t *testing.T) {
	for _, what := range []string{"claim", "proof", "confirm", "wrong identity", "adoption", "new revision"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			p := brokerDialFixtureV3(t)
			_, setup := p.begin(t)
			defer setup.Cancel()
			_, path := brokerTestPath(t)
			path.Role, path.Socket, path.Attempt[0] = V3TestDial, 6, 6
			lost := make(chan struct{})
			switch what {
			case "claim":
				a.NoError(p.block(false))
				_, err := setup.Claim(path, lost)
				a.ErrorIs(err, peerstate.ErrStale)
				a.Empty(p.Brokers.store.trust.pending)
			case "proof", "wrong identity":
				x, err := setup.Claim(path, lost)
				a.NoError(err)
				id := p.live.channel.Identity
				if what == "proof" {
					a.NoError(p.block(true))
				} else {
					id = syntheticV3Peer(t, 61)
				}
				c, ask, err := x.Proof(path, id, p.live.channel.Observed)
				a.Error(err)
				a.Zero(ask)
				a.Zero(c)
			case "confirm", "adoption":
				c, ch := brokerTestProof(t, setup, path, lost, p.live.channel.Identity)
				a.NoError(p.block(false))
				if what == "confirm" {
					a.Error(c.Check(p.ctx, path))
				}
				g, err := c.Ready(ch)
				a.Error(err)
				a.Zero(g)
			case "new revision":
				serviceEditV3(t, p.Brokers.store, p.live.owner.active.current, servicepin.Replace, syntheticV3Peer(t, 62))
				_, err := setup.Claim(path, lost)
				a.ErrorIs(err, ErrV3Request)
			}
			setup.Cancel()
			a.Empty(p.Brokers.store.trust.pending)
			if what != "new revision" {
				a.NoError(p.live.check())
			}
		})
	}
}

func TestV3BrokerDialGrantLifetime(t *testing.T) {
	for _, what := range []string{"caller", "epoch", "lookup", "bound"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			p := brokerDialFixtureV3(t)
			ctx, cancel := context.WithCancel(p.ctx)
			defer cancel()
			p.ctx = ctx
			q, setup := p.begin(t)
			defer setup.Cancel()
			if what == "bound" {
				live := p.activate(t, setup, 2)
				defer live.grant.Close()
				pair, err := p.bind(q, live)
				a.NoError(err)
				cancel()
				_, err = pair.Current()
				a.ErrorIs(err, context.Canceled)
				_, err = live.grant.ServiceID(t.Context(), live.channel)
				a.ErrorIs(err, ErrV3Grant)
				a.NoError(live.check()) // active service can finish cleanup
				return
			}
			_, path := brokerTestPath(t)
			path.Role, path.Socket, path.Attempt[0] = V3TestDial, 7, 7
			c, ch := brokerTestProof(t, setup, path, make(chan struct{}), p.live.channel.Identity)
			g, err := c.Ready(ch)
			a.NoError(err)
			defer g.Close()
			want := context.Canceled
			if what == "epoch" {
				a.NoError(p.block(false))
				want = peerstate.ErrStale
			} else {
				cancel()
			}
			if what == "lookup" {
				id, err := g.ServiceID(t.Context(), ch)
				a.ErrorIs(err, want)
				a.Zero(id)
			} else {
				auth, id, err := g.Activate(t.Context(), ch)
				a.ErrorIs(err, want)
				a.Zero(auth)
				a.Zero(id)
			}
			a.True(servicePathLost(g.Done()))
			a.Len(p.Brokers.store.trust.live, 1)
			a.NoError(p.live.check())
		})
	}
}

func BenchmarkV3BrokerDialTrial(b *testing.B) {
	for _, what := range []string{"selection", "issue", "handoff"} {
		b.Run(what, func(b *testing.B) {
			p := brokerDialFixtureV3(b)
			b.ReportAllocs()
			var i byte
			for b.Loop() {
				switch what {
				case "selection":
					_, err := p.Ledger.SelectBrokerDial(p.ctx, p.Brokers, p.pin, p.target)
					if err != nil {
						b.Fatal(err)
					}
				case "issue":
					_, s := p.begin(b)
					s.Cancel()
				case "handoff":
					q, s := p.begin(b)
					i = i%250 + 1
					live := p.activate(b, s, i+1)
					_, err := p.bind(q, live)
					live.grant.Close()
					if err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}
