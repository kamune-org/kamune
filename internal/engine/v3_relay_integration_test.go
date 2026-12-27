//go:build kamune_v3_integration

package engine

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

func relayOwner(t *testing.T) (V3TestOwner, V3TestRelayTarget) {
	t.Helper()
	a := require.New(t)
	o, err := V3TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	target := targetV3(t, serviceaddr.Relay)
	return o, V3TestRelayTarget{Address: target.address, Installation: target.ref, Mode: relaywire.Create}
}

func relayProof(t *testing.T, x V3TestRelaySetup, id attest.PublicIdentity, token V3TestRelayToken) (*V3TestRelayRegistration, relaywire.Register) {
	t.Helper()
	a := require.New(t)
	t.Cleanup(x.Cancel)
	ex, err := x.Claim(make(chan struct{}))
	a.NoError(err)
	p, q, err := ex.Proof(id, token)
	a.NoError(err)
	a.Zero(q)
	t.Cleanup(p.Discard)
	r, err := p.Request()
	a.NoError(err)
	_, err = p.Request()
	a.ErrorIs(err, ErrV3Request)
	a.Equal(ex.Mode(), r.Mode)
	return p, r
}

func TestV3RelayRegistrationTrust(t *testing.T) {
	a := require.New(t)
	o, target := relayOwner(t)
	port := o.Relays()
	id := syntheticV3Peer(t, 62)
	service, err := id.RelayServiceID()
	a.NoError(err)
	count := 0
	token := func(ctx context.Context, got [32]byte) (relaywire.Token, error) {
		a.NoError(ctx.Err())
		a.Equal(service, got)
		count++
		return relaywire.Token{Value: [32]byte{4}}, nil
	}
	var empty attest.PublicIdentity
	auto := target
	auto.Automatic = true
	_, err = port.Begin(t.Context(), auto, empty)
	a.ErrorIs(err, ErrV3ServiceTrust)
	d, err := port.Begin(t.Context(), target, empty)
	a.NoError(err)
	ex, err := d.Claim(make(chan struct{}))
	a.NoError(err)
	a.Equal(target.Address.Key(), ex.Key())
	_, err = d.Claim(make(chan struct{}))
	a.ErrorIs(err, ErrV3Request)
	p, q, err := ex.Proof(id, token)
	a.ErrorIs(err, ErrV3ApprovalRequired)
	a.Nil(p)
	a.Equal(id, q.Candidate())
	a.Zero(count)
	a.ErrorIs(ex.WireContext().Err(), context.Canceled)
	d.Cancel()
	x, err := port.Approve(q, id)
	a.NoError(err)
	p, r := relayProof(t, x, id, token)
	a.Equal(1, count)
	bad := relaywire.Registered{Token: r.Token, Use: r.Use}
	bad.Token.Value[2]++
	_, err = p.Adopt(bad, time.Now())
	a.ErrorIs(err, relaywire.ErrRegistration)
	_, err = port.Begin(t.Context(), auto, empty)
	a.ErrorIs(err, ErrV3ServiceTrust)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	x, err = port.Begin(ctx, target, id)
	a.NoError(err)
	p, r = relayProof(t, x, id, token)
	at := time.Now()
	g, err := p.Adopt(relaywire.Registered{Token: r.Token, Use: r.Use}, at)
	a.NoError(err)
	defer g.Close()
	cancel()
	a.Equal(at, g.Registered())
	_, err = g.Check()
	a.NoError(err)
	other := syntheticV3Peer(t, 63)
	x, err = port.Begin(t.Context(), auto, empty)
	a.NoError(err)
	ex, err = x.Claim(make(chan struct{}))
	a.NoError(err)
	_, _, err = ex.Proof(other, token)
	a.ErrorIs(err, ErrV3ServiceTrust)
	a.Equal(2, count)
	a.NoError(o.Close())
	<-g.Done()
	_, err = g.Check()
	a.ErrorIs(err, ErrV3Grant)
}

func TestV3RelayReleaseLost(t *testing.T) {
	a := require.New(t)
	o, target := relayOwner(t)
	id := syntheticV3Peer(t, 72)
	x, err := o.Relays().Begin(t.Context(), target, id)
	a.NoError(err)
	lost := make(chan struct{})
	ex, err := x.Claim(lost)
	a.NoError(err)
	p, _, err := ex.Proof(id, func(context.Context, [32]byte) (relaywire.Token, error) {
		close(lost)
		return relaywire.Token{Value: [32]byte{1}}, nil
	})
	a.ErrorIs(err, ErrV3Request)
	a.Nil(p)
	target.Automatic = true
	_, err = o.Relays().Begin(t.Context(), target, attest.PublicIdentity{})
	a.ErrorIs(err, ErrV3ServiceTrust)
}

func TestV3RelayInvitation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		h, err := relayhub.New(relayhub.Limits{Sessions: 3, Queue: 2, TTLSecs: 30})
		a.NoError(err)
		defer h.Close()
		o, target := relayOwner(t)
		remote, _ := relayOwner(t)
		id := syntheticV3Peer(t, 50)
		now := uint64(time.Now().Unix())
		expiry := now + 600
		until := time.Now().Add(30 * time.Second)
		x, err := o.Relays().Issue(t.Context(), target, id, expiry)
		a.NoError(err)
		p, r := relayProof(t, x, id, nil)
		l, ack, err := h.Register(t.Context(), r)
		a.NoError(err)
		g, err := p.Adopt(ack.(relaywire.Registered), time.Now())
		a.NoError(err)
		defer g.Close()
		a.Equal(until, g.OfferEnd())
		link, err := g.Share()
		a.NoError(err)
		target.Mode = relaywire.Join
		var zero attest.PublicIdentity
		issuer := o.Key.Identity()
		_, err = remote.Relays().Redeem(t.Context(), target, zero, issuer, link)
		a.ErrorIs(err, ErrV3ServiceTrust)
		_, err = o.Relays().Redeem(t.Context(), target, id, issuer, link)
		a.ErrorIs(err, ErrV3ServiceTrust)
		_, err = remote.Relays().Redeem(t.Context(), target, id, id, link)
		a.ErrorIs(err, ErrV3ServiceTrust)
		time.Sleep(15 * time.Second)
		x, err = remote.Relays().Redeem(t.Context(), target, id, issuer, link)
		a.NoError(err)
		p, j := relayProof(t, x, id, nil)
		a.Equal(now+30, j.Expiry)
		a.Equal(r.Token, j.Token)
		d, ack, err := h.Register(t.Context(), j)
		a.NoError(err)
		a.NotNil(d)
		joined, err := p.Adopt(ack.(relaywire.Registered), time.Now())
		a.NoError(err)
		defer joined.Close()
		fp, ok := joined.Inviter()
		a.True(ok)
		want, err := issuer.PeerFingerprint()
		a.NoError(err)
		a.Equal(want, fp)
		event, err := l.Next(t.Context())
		a.NoError(err)
		match := event.(relaywire.Matched)
		at, err := g.Matched(match)
		a.NoError(err)
		a.Equal(time.Now(), at)
		a.Zero(g.OfferEnd())
		_, err = g.Share()
		a.ErrorIs(err, invitation.ErrAcceptance)
		time.Sleep(16 * time.Second)
		_, err = g.Check()
		a.NoError(err)
		_, err = g.Matched(match)
		a.ErrorIs(err, invitation.ErrAcceptance)
		_, err = remote.Relays().Redeem(t.Context(), target, id, issuer, link)
		a.ErrorIs(err, invitation.ErrExpired)
	})
}

func TestV3RelayFreshReplacement(t *testing.T) {
	a := require.New(t)
	o, target := relayOwner(t)
	port := o.Relays()
	id := syntheticV3Peer(t, 40)
	next := syntheticV3Peer(t, 41)
	x, err := port.Begin(t.Context(), target, id)
	a.NoError(err)
	p, r := relayProof(t, x, id, func(context.Context, [32]byte) (relaywire.Token, error) {
		return relaywire.Token{Value: [32]byte{3}}, nil
	})
	g, err := p.Adopt(relaywire.Registered{Token: r.Token, Use: r.Use}, time.Now())
	a.NoError(err)
	defer g.Close()
	expiry := uint64(time.Now().Unix()) + 60
	target.Address, err = serviceaddr.Parse("tls://another.example:443", serviceaddr.Relay, serviceaddr.Manual)
	a.NoError(err)
	q, err := port.Replace(t.Context(), target, next, expiry)
	a.NoError(err)
	x, err = port.Approve(q, next)
	a.NoError(err)
	p, fresh := relayProof(t, x, next, nil)
	a.Equal(relaywire.Once, fresh.Use)
	a.NotEqual(r.Token, fresh.Token)
	_, err = g.Check()
	a.NoError(err)
	ack := relaywire.Registered{Use: fresh.Use, Token: fresh.Token, Expiry: expiry, Instance: [16]byte{1}}
	winner, err := p.Adopt(ack, time.Now())
	a.NoError(err)
	defer winner.Close()
	_, err = g.Check()
	a.ErrorIs(err, ErrV3Grant)
	_, err = winner.Share()
	a.NoError(err)
	target.Automatic = true
	x, err = port.Begin(t.Context(), target, attest.PublicIdentity{})
	a.NoError(err)
	_, err = x.Claim(make(chan struct{}))
	a.NoError(err)
	x.Cancel()
}
