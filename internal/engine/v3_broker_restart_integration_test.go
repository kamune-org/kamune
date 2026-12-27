//go:build kamune_v3_integration

package engine

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/servicepin"
)

func (old activeBrokerV3) loss(t testing.TB) V3TestBrokerRestart {
	t.Helper()
	a := require.New(t)
	r, err := old.owner.SignalLoss(old.channel, old.service)
	a.NoError(err)
	a.ErrorIs(old.check(), ErrV3Grant)
	_, err = old.owner.SignalLoss(old.channel, old.service)
	a.ErrorIs(err, ErrV3Grant)
	old.grant.Close()
	return r
}

func (old activeBrokerV3) restart(t testing.TB, r V3TestBrokerRestart) activeBrokerV3 {
	t.Helper()
	a := require.New(t)
	setup, err := r.Begin(t.Context(), old.grant)
	a.NoError(err)
	defer setup.Cancel()
	path := old.channel.V3TestBrokerAttempt
	path.Attempt[0]++
	c, ch := brokerTestProof(t, setup, path, old.lost, old.channel.Identity)
	ch.Channel[0] = old.channel.Channel[0] + 1
	g, err := c.Ready(ch)
	a.NoError(err)
	t.Cleanup(g.Close)
	auth, id, err := g.Activate(t.Context(), ch)
	a.NoError(err)
	a.Equal(old.service, id)
	a.True(auth.active.current == old.owner.active.current)
	a.True(auth.active.previous == old.owner.active.setup && auth.active.setup != auth.active.previous)
	return activeBrokerV3{auth, g, ch, id, old.lost}
}

func TestV3BrokerRestartBinding(t *testing.T) {
	for _, what := range []string{"success", "wrong grant", "live grant", "socket lost", "canceled", "replacement", "replacement back", "after issue", "expired", "no grant"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				b := portV3(t)
				old := activeBrokerTestV3(t, b, 1, 1)
				other := activeBrokerTestV3(t, b, 1, 2)
				changed := old.channel
				changed.Role = V3TestDial
				_, err := old.owner.SignalLoss(changed, old.service)
				a.ErrorIs(err, ErrV3Grant)
				a.NoError(old.check())
				switch what {
				case "expired", "no grant":
					if what == "expired" {
						time.Sleep(time.Hour)
					} else {
						old.grant.Close()
					}
					_, err = old.owner.SignalLoss(old.channel, old.service)
					a.ErrorIs(err, ErrV3Grant)
					return
				case "live grant":
					r, err := old.owner.SignalLoss(old.channel, old.service)
					a.NoError(err)
					_, err = r.Begin(t.Context(), old.grant)
					a.ErrorIs(err, ErrV3Grant)
					old.grant.Close()
					_, err = r.Begin(t.Context(), old.grant)
					a.ErrorIs(err, ErrV3Grant)
					return
				}
				r := old.loss(t)
				a.Equal("[redacted]", fmt.Sprintf("%#v", r))
				a.Equal("[redacted]", slog.AnyValue(r).Resolve().String())
				raw, err := json.Marshal(r)
				a.NoError(err)
				a.Equal("\"[redacted]\"", string(raw))
				if what == "success" {
					fresh := old.restart(t, r)
					a.NoError(other.check())
					next := fresh.restart(t, fresh.loss(t))
					a.NoError(next.check())
					a.True(next.owner.active.previous != old.owner.active.setup)
				} else {
					grant := old.grant
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					replace := func() {
						before := old.owner.active.current
						now := serviceEditV3(t, b.store, before, servicepin.Replace, syntheticV3Peer(t, 43))
						if what == "replacement back" {
							changed := serviceEditV3(t, b.store, now, servicepin.Replace, before.Identity())
							a.Greater(changed.Number(), before.Number())
						}
					}
					want := ErrV3Grant
					switch what {
					case "wrong grant":
						grant = other.grant
					case "socket lost":
						close(old.lost)
					case "canceled":
						cancel()
						want = context.Canceled
					case "replacement", "replacement back":
						replace()
						want = ErrV3ServiceTrust
					}
					setup, err := r.Begin(ctx, grant)
					if what == "after issue" {
						a.NoError(err)
						replace()
						path := old.channel.V3TestBrokerAttempt
						path.Attempt[0]++
						_, err = setup.Claim(path, old.lost)
						a.ErrorIs(err, ErrV3Request)
					} else {
						a.ErrorIs(err, want)
						a.Zero(setup)
					}
				}
				_, err = r.Begin(t.Context(), old.grant)
				a.ErrorIs(err, ErrV3Grant)
				synctest.Wait()
				a.Empty(b.store.trust.pending)
			})
		})
	}
}

func TestV3BrokerRestartConstraints(t *testing.T) {
	for _, what := range []string{"socket", "lifetime", "local", "remote", "role", "attempt", "channel", "proof", "wrong role at origin"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			b := portV3(t)
			if what == "wrong role at origin" {
				target, path := brokerTestPath(t)
				target.Role, path.Role = V3TestDial, V3TestDial
				id := syntheticV3Peer(t, 24)
				setup, err := b.Begin(t.Context(), target, id)
				a.NoError(err)
				permit, ch := brokerTestProof(t, setup, path, make(chan struct{}), id)
				grant, err := permit.Ready(ch)
				a.NoError(err)
				owner, sid, err := grant.Activate(t.Context(), ch)
				a.NoError(err)
				_, err = owner.SignalLoss(ch, sid)
				a.ErrorIs(err, ErrV3Grant)
				_, err = owner.Decide(ch, sid)
				a.NoError(err)
				return
			}
			old := activeBrokerTestV3(t, b, 1, 1)
			setup, err := old.loss(t).Begin(t.Context(), old.grant)
			a.NoError(err)
			defer setup.Cancel()
			path, lost := old.channel.V3TestBrokerAttempt, old.lost
			path.Attempt[0]++
			switch what {
			case "socket":
				path.Socket++
			case "lifetime":
				lost = make(chan struct{})
			case "local":
				path.Local = netip.MustParseAddrPort("10.0.0.1:5001")
			case "remote":
				path.Remote = netip.MustParseAddrPort("192.0.2.1:9001")
			case "role":
				path.Role = V3TestDial
			case "attempt":
				path.Attempt = old.channel.Attempt
			case "channel":
				permit, ch := brokerTestProof(t, setup, path, lost, old.channel.Identity)
				ch.Channel = old.channel.Channel
				_, err = permit.Ready(ch)
				a.ErrorIs(err, ErrV3ServiceTrust)
				return
			case "proof":
				x, err := setup.Claim(path, lost)
				a.NoError(err)
				c, q, err := x.Proof(path, syntheticV3Peer(t, 17), old.channel.Observed)
				a.Error(err)
				a.NotErrorIs(err, ErrV3ApprovalRequired)
				a.Zero(c)
				a.Zero(q)
				return
			}
			_, err = setup.Claim(path, lost)
			a.ErrorIs(err, ErrV3ServiceTrust)
			_, err = setup.Claim(path, lost)
			a.ErrorIs(err, ErrV3Request)
		})
	}
}

func TestV3BrokerRestartCopies(t *testing.T) {
	a := require.New(t)
	old := activeBrokerTestV3(t, portV3(t), 1, 1)
	results := make(chan V3TestBrokerRestart, 12)
	var wg sync.WaitGroup
	for range cap(results) {
		wg.Go(func() {
			r, err := old.owner.SignalLoss(old.channel, old.service)
			if err == nil {
				results <- r
			}
		})
	}
	wg.Wait()
	a.Len(results, 1)
	r := <-results
	old.grant.Close()
	issued := make(chan V3TestBrokerSetup, cap(results))
	for range cap(results) {
		copy := r
		wg.Go(func() {
			x, err := copy.Begin(t.Context(), old.grant)
			if err == nil {
				issued <- x
			}
		})
	}
	wg.Wait()
	a.Len(issued, 1)
	(<-issued).Cancel()
}
