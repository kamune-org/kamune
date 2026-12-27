//go:build kamune_v3_integration

package engine

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Synthetic acceptance only here. Broker integration tests use real
// Records and the registry's randomly assigned registration instance.
func testBrokerLink(t *testing.T, b V3TestBrokers, expiry uint64) (string, V3TestBrokerUse) {
	t.Helper()
	a := require.New(t)
	l := activeBrokerTestV3(t, b, 1, 1)
	order, err := l.owner.Issue(l.channel, l.service, expiry)
	a.NoError(err)
	defer order.Close()
	used, err := l.owner.Use(l.channel, l.service, order)
	a.NoError(err)
	t.Cleanup(used.Share.Discard)
	a.False(used.Dial)
	a.Zero(used.Request.Instance)
	instance := [16]byte{7}
	a.NoError(used.Request.Clock.Bind(time.Now(), instance, expiry))
	link, err := used.Share.Share(time.Now(), used.Request.Clock, instance, expiry)
	a.NoError(err)
	return link, used
}

func testBrokerRedemption(t testing.TB, setup V3TestBrokerSetup, seq byte) activeBrokerV3 {
	t.Helper()
	a := require.New(t)
	_, path := brokerTestPath(t)
	path.Role = V3TestDial
	path.Socket = uint64(seq)
	path.Attempt[0] = seq
	lost := make(chan struct{})
	permit, ch := brokerTestProof(t, setup, path, lost, syntheticV3Peer(t, 1))
	ch.Channel[0] = seq
	g, err := permit.Ready(ch)
	a.NoError(err)
	auth, id, err := g.Activate(t.Context(), ch)
	a.NoError(err)
	return activeBrokerV3{auth, g, ch, id, lost}
}

func TestV3BrokerInvitationOrdering(t *testing.T) {
	a := require.New(t)
	issuer, receiver := portV3(t), portV3(t)
	expiry := uint64(time.Now().Unix() + 600)
	text, out := testBrokerLink(t, issuer, expiry)
	own := issuer.store.key.Identity()
	fp, err := own.PeerFingerprint()
	a.NoError(err)
	goal, _ := brokerTestPath(t)
	goal.Role = V3TestDial
	pin := syntheticV3Peer(t, 1)
	setup, order, err := receiver.Redeem(t.Context(), goal, pin, own, text)
	a.NoError(err)
	defer order.Close()
	witness, inviter := order.Attempt()
	a.Equal(fp, inviter)
	a.NotZero(witness)
	path := testBrokerRedemption(t, setup, 2)
	a.Equal(goal.Installation, path.owner.active.target.ref)
	digest, present := path.owner.active.target.address.Constraint()
	a.True(present)
	dp, err := pin.DeploymentFingerprint()
	a.NoError(err)
	a.Equal(dp, digest)
	_, err = path.owner.Issue(path.channel, path.service, expiry)
	a.ErrorIs(err, ErrV3Grant)
	in, err := path.owner.Use(path.channel, path.service, order)
	a.NoError(err)
	a.True(in.Dial)
	a.True(witness == in.Request.Attempt)
	a.False(witness == out.Request.Attempt)
	a.Equal(fp, in.Inviter)
	a.Equal(own, in.Expected)
	a.Zero(in.Share)
	a.True(in.Request.RID == out.Request.RID)
	a.Equal([16]byte{7}, in.Request.Instance)
	a.Equal(expiry, in.Request.Expiry)
	_, err = path.owner.Use(path.channel, path.service, order)
	a.ErrorIs(err, ErrV3Request)
	for _, v := range []any{order, order.order, out, in} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", v))
		a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
		encoded, err := json.Marshal(v)
		a.NoError(err)
		a.Equal(`"[redacted]"`, string(encoded))
	}
	// A known pin can authorize setup. An order for a new setup can
	// never be consumed on the older channel, even at the same store.
	another, second, err := receiver.Redeem(t.Context(), goal, attest.PublicIdentity{}, attest.PublicIdentity{}, text)
	a.NoError(err)
	defer second.Close()
	otherWitness, _ := second.Attempt()
	a.False(witness == otherWitness)
	next := testBrokerRedemption(t, another, 3)
	_, err = path.owner.Use(path.channel, path.service, second)
	a.ErrorIs(err, ErrV3Grant)
	_, err = next.owner.Use(next.channel, next.service, second)
	a.ErrorIs(err, ErrV3Request)
	other := portV3(t)
	foreign, third, err := other.Redeem(t.Context(), goal, pin, own, text)
	a.NoError(err)
	defer third.Close()
	same := testBrokerRedemption(t, foreign, 2)
	// Even a repeated socket, channel and attempt number cannot
	// reattach an import made on another store lifetime.
	a.NotSame(same.owner.active.setup, path.owner.active.setup)
	_, err = path.owner.Use(path.channel, path.service, third)
	a.ErrorIs(err, ErrV3Grant)
	a.NoError(same.check())
}

func TestV3BrokerInvitationPreflight(t *testing.T) {
	a := require.New(t)
	issuer, receiver := portV3(t), portV3(t)
	text, _ := testBrokerLink(t, issuer, uint64(time.Now().Unix()+60))
	goal, _ := brokerTestPath(t)
	goal.Role = V3TestDial
	pin, empty := syntheticV3Peer(t, 1), attest.PublicIdentity{}
	wrong := syntheticV3Peer(t, 9)
	for _, what := range []string{"unknown", "self", "automatic", "role", "changed endpoint", "conflicting address", "malformed", "other deployment", "other peer", "canceled"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			b, target, service, peer, link := receiver, goal, pin, empty, text
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch what {
			case "unknown":
				service = empty
			case "self":
				b = issuer
			case "automatic":
				target.Automatic = true
			case "role":
				target.Role = V3TestListen
			case "changed endpoint":
				address, err := serviceaddr.Parse("udp://192.0.2.1:9001", serviceaddr.Broker, serviceaddr.Manual)
				a.NoError(err)
				target.Address = address
			case "conflicting address":
				other, err := target.Address.Shared([32]byte{})
				a.NoError(err)
				target.Address = other.Address()
			case "malformed":
				link += " "
			case "other deployment":
				service = wrong
			case "other peer":
				peer = wrong
			case "canceled":
				cancel()
			}
			setup, q, err := b.Redeem(ctx, target, service, peer, link)
			a.Error(err)
			a.Zero(setup)
			a.Zero(q)
			a.NotContains(err.Error(), link)
			b.store.mu.Lock()
			count := len(b.store.trust.pending)
			b.store.mu.Unlock()
			a.Zero(count)
		})
	}
	goal.Automatic = true
	_, err := receiver.Begin(t.Context(), goal, pin)
	a.ErrorIs(err, ErrV3ServiceTrust)
}

func TestV3BrokerInvitationRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		issuer, receiver := portV3(t), portV3(t)
		expiry := uint64(time.Now().Unix() + 2)
		text, _ := testBrokerLink(t, issuer, expiry)
		goal, _ := brokerTestPath(t)
		goal.Role = V3TestDial
		dep := syntheticV3Peer(t, 1)
		setup, cancelled, err := receiver.Redeem(t.Context(), goal, dep, attest.PublicIdentity{}, text)
		a.NoError(err)
		cancelled.Close()
		<-setup.ticket.done
		_, err = cancelled.order.link.Destination(time.Now())
		a.ErrorIs(err, invitation.ErrLink)
		setup, order, err := receiver.Redeem(t.Context(), goal, dep, attest.PublicIdentity{}, text)
		a.NoError(err)
		defer order.Close()
		path := testBrokerRedemption(t, setup, 2)
		waiting, pending, err := receiver.Redeem(t.Context(), goal, dep, attest.PublicIdentity{}, text)
		a.NoError(err)
		defer pending.Close()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		<-waiting.ticket.done
		_, err = path.owner.Use(path.channel, path.service, order)
		a.ErrorIs(err, invitation.ErrExpired)
		a.NoError(path.check())
	})
}

func TestV3BrokerInvitationTransferOnce(t *testing.T) {
	a := require.New(t)
	b := portV3(t)
	one := activeBrokerTestV3(t, b, 1, 1)
	two := activeBrokerTestV3(t, b, 1, 2)
	issue := func() V3TestBrokerOrder {
		q, err := one.owner.Issue(one.channel, one.service, uint64(time.Now().Unix()+60))
		a.NoError(err)
		return q
	}
	q := issue()
	_, err := two.owner.Use(two.channel, two.service, q)
	a.ErrorIs(err, ErrV3Grant)
	_, err = one.owner.Use(one.channel, one.service, q)
	a.ErrorIs(err, ErrV3Request)
	for range 12 {
		q := issue()
		var wg sync.WaitGroup
		var result [2]V3TestBrokerUse
		var errs [2]error
		for i := range errs {
			wg.Go(func() { result[i], errs[i] = one.owner.Use(one.channel, one.service, q) })
		}
		wg.Go(q.Close)
		wg.Wait()
		winners := 0
		for i, err := range errs {
			if err == nil {
				winners++
				result[i].Share.Discard()
			} else {
				a.ErrorIs(err, ErrV3Request)
				a.Zero(result[i])
			}
		}
		a.LessOrEqual(winners, 1)
	}
	retired := issue()
	one.grant.Close()
	_, err = one.owner.Use(one.channel, one.service, retired)
	a.ErrorIs(err, ErrV3Grant)
	a.NoError(two.check())
}
