//go:build kamune_v3_integration

package peer

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func (b routeBinding) replaceChannel(t testing.TB, ctx context.Context, req engine.V3TestBrokerRestart) routeBinding {
	t.Helper()
	a := require.New(t)
	setup, err := req.Begin(ctx, b.grant)
	a.NoError(err)
	defer setup.Cancel()
	path := b.ch.V3TestBrokerAttempt
	path.Attempt[0]++
	x, err := setup.Claim(path, b.lost)
	a.NoError(err)
	ch := b.ch
	ch.Channel[0]++
	ch.V3TestBrokerAttempt = path
	ch.Observed = netip.MustParseAddrPort("192.0.2.10:8002")
	c, q, err := x.Proof(path, ch.Identity, ch.Observed)
	a.NoError(err)
	a.Zero(q)
	ch.First = c.First()
	grant, err := c.Ready(ch)
	a.NoError(err)
	t.Cleanup(grant.Close)
	auth, id, err := grant.Activate(ctx, ch)
	a.NoError(err)
	return routeBinding{a: auth, ch: ch, id: id, grant: grant, target: b.target, lost: b.lost}
}

func TestBrokerRestoreChoice(t *testing.T) {
	for _, what := range []string{"old close", "new close", "independent channel", "different caller", "different owner", "changed service", "disabled", "owner shutdown", "canceled", "cleared suspension", "socket closed"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			self, other := confirmedBrokerEndpoints(t)
			local := self.V3TestBrokerPeers
			base := brokerPeerCtx(t)
			ctx, cancel := context.WithCancel(base)
			defer cancel()
			first := routeGrant(t, self, engine.V3TestListen, 1)
			second := routeGrant(t, self, engine.V3TestListen, 3)
			choice := first.selectFor(t, self, other.id)
			unrelated := second.selectFor(t, self, other.id)
			prior := first.use(t, choice)
			defer clear(prior.RID[:])
			old, err := prior.Path.ListenerKey()
			a.NoError(err)
			r, err := first.a.SignalLoss(first.ch, first.id)
			a.NoError(err)
			_, err = choice.PrepareRestore(ctx, local, r)
			a.ErrorIs(err, engine.ErrV3Grant)
			first.grant.Close()
			_, err = choice.Order(ctx)
			a.ErrorIs(err, engine.ErrV3Grant)
			_, err = unrelated.PrepareRestore(ctx, local, r)
			a.ErrorIs(err, engine.ErrV3Grant)
			_, err = choice.PrepareRestore(ctx, other.V3TestBrokerPeers, r)
			a.ErrorIs(err, ErrAssociation)
			req, err := choice.PrepareRestore(ctx, local, r)
			a.NoError(err)
			a.NoError(req.Watch().CheckAt(first.ch.First))
			for _, v := range []any{req, &req, choice} {
				a.Equal("[redacted]", fmt.Sprintf("%#v", v))
				a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
				raw, err := json.Marshal(v)
				a.NoError(err)
				a.Equal("\"[redacted]\"", string(raw))
			}
			fresh := first.replaceChannel(t, ctx, r)
			_, err = choice.PrepareRestore(ctx, local, r)
			a.ErrorIs(err, engine.ErrV3Grant)
			use, caller, owner := fresh, ctx, local
			var want error
			switch what {
			case "independent channel":
				use = second
				want = engine.ErrV3Grant
			case "different caller":
				caller = base
				want = ErrAssociation
			case "different owner":
				owner = other.V3TestBrokerPeers
				want = ErrAssociation
			case "changed service":
				use.id[0] ^= 1
				want = engine.ErrV3Grant
			case "disabled":
				choice.Close()
				want = ErrRouting
			case "owner shutdown":
				a.NoError(self.Close())
				want = ErrOwnerUnavailable
			case "canceled":
				cancel()
				want = context.Canceled
			case "cleared suspension":
				edit := func(match bool) {
					a.NoError(self.store.Ledger.Apply(nil, func(l *peerstate.Ledger) error {
						rel := l.Peers[other.id]
						marker, err := rel.Arm(rel.PairRevision)
						if err != nil {
							return err
						}
						if !match {
							_, _, err = rel.Compare(marker, peerstate.Generation{}, false)
							return err
						}
						_, clearance, err := rel.Compare(marker, rel.Generation, true)
						if err != nil {
							return err
						}
						return rel.Clear(clearance)
					}))
				}
				edit(false)
				edit(true)
				// A newly selected choice can be current while the
				// exact original pairing epoch remains dead.
				fresh.selectFor(t, self, other.id)
				want = peerstate.ErrStale
			case "socket closed":
				close(first.lost)
				want = engine.ErrV3Grant
			}
			copy := req
			rebound, err := req.Rebind(caller, owner, use.a, use.ch, use.id)
			_, again := copy.Rebind(ctx, local, fresh.a, fresh.ch, fresh.id)
			a.ErrorIs(again, ErrAssociation)
			if want != nil {
				a.ErrorIs(err, want)
				a.Zero(rebound)
				return
			}
			a.NoError(err)
			got := fresh.use(t, rebound)
			defer clear(got.RID[:])
			a.True(got.RID == prior.RID)
			key, err := got.Path.ListenerKey()
			a.NoError(err)
			a.True(old == key)
			_, err = prior.Life.Decide(fresh.a, fresh.ch, fresh.id)
			a.ErrorIs(err, engine.ErrV3Grant)
			_, err = got.Life.Decide(first.a, first.ch, first.id)
			a.ErrorIs(err, engine.ErrV3Grant)
			if what == "old close" {
				choice.Close()
			} else {
				rebound.Close()
			}
			_, err = rebound.Order(ctx)
			a.ErrorIs(err, ErrRouting)
			_, err = got.Life.Decide(fresh.a, fresh.ch, fresh.id)
			a.ErrorIs(err, ErrRouting)
			_, err = unrelated.Order(ctx)
			a.NoError(err)
		})
	}
}
