//go:build kamune_v3_integration

package invitation

import (
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

func brokerDeployment(t testing.TB) (attest.PublicIdentity, [32]byte, serviceaddr.Endpoint) {
	t.Helper()
	a := require.New(t)
	var v struct {
		Input map[string]string `json:"input"`
	}
	a.NoError(json.Unmarshal(source(t, "components.json", "core.identity"), &v))
	d, err := peercred.DeploymentFromSeeds(unhex(t, v.Input["ed25519_seed_hex"], 32), unhex(t, v.Input["mldsa65_seed_hex"], 32))
	a.NoError(err)
	defer d.Close()
	dep := d.Identity()
	id, err := dep.BrokerServiceID()
	a.NoError(err)
	endpoint, err := serviceaddr.ParseShared("udp://broker.example:2555" + testDP)
	a.NoError(err)
	dp, err := dep.DeploymentFingerprint()
	a.NoError(err)
	a.Equal(dp, endpoint.Digest())
	return dep, id, endpoint
}

func TestV3PreviewOneUse(t *testing.T) {
	a := require.New(t)
	now := testTime().start
	for _, id := range []string{"invite.tcp", "invite.udp"} {
		var v example
		a.NoError(json.Unmarshal(source(t, "invitations.json", id), &v))
		preview, summary, err := V3TestInspect(v.Expected.Link, now)
		a.NoError(err)
		a.Equal(v.Expected.Expiry, summary.Expires)
		a.Equal(v.Input.Endpoint, summary.Endpoint.String())
		ctx := preview.Bind(t.Context())
		clock := preview.d
		_, d, err := imported(ctx, "", now.Add(time.Second))
		a.NoError(err)
		a.Same(clock, d)
		_, _, err = imported(ctx, "", now)
		a.ErrorIs(err, ErrLink)
		for _, decline := range []bool{true, false} {
			p, info, err := V3TestInspect(v.Expected.Link, now)
			a.NoError(err)
			if decline {
				p.Discard()
			}
			_, _, err = imported(p.Bind(t.Context()), "", info.Until)
			a.Error(err)
		}
	}
}

func TestV3BrokerInvitationInputs(t *testing.T) {
	a := require.New(t)
	dep, id, endpoint := brokerDeployment(t)
	now := testTime().start
	// Parse the frozen UDP invitation without relying on a dial or a
	// resolver. Exercise the frozen RID independently using the same
	// deployment and the earlier component token.
	var udp example
	a.NoError(json.Unmarshal(source(t, "invitations.json", "invite.udp"), &udp))
	link, err := V3TestParseBroker(udp.Expected.Link, now)
	a.NoError(err)
	target, err := link.Destination(now)
	a.NoError(err)
	a.Equal(endpoint, target.Endpoint)
	a.Equal(unhex(t, udp.Input.Inviter, 32), target.Inviter[:])
	a.Equal(int64(udp.Expected.Expiry), target.Until.Unix())
	same, err := V3TestParseBroker(udp.Expected.Link, now)
	a.NoError(err)
	defer same.Discard()
	a.False(same.Attempt() == link.Attempt())
	a.NotZero(link.Attempt())
	original := link.Attempt()
	got, err := link.Register(now, false, endpoint, dep, id)
	a.NoError(err)
	a.True(original == got.Attempt)
	a.True(link.Attempt() == original)
	a.Equal(udp.Expected.Expiry, got.Expiry)
	a.Equal(udp.Input.Created, got.Created)
	a.Equal(unhex(t, udp.Input.Instance, 16), got.Instance[:])
	a.True(got.Clock.Matches(got.Created, got.Expiry, got.Instance))
	a.NotZero(got.RID)
	a.Zero(link.state.ticket)
	var rid struct {
		Input    map[string]string `json:"input"`
		Expected map[string]string `json:"expected"`
	}
	a.NoError(json.Unmarshal(source(t, "components.json", "routing.invitation"), &rid))
	p := testPayload(t, "udp://broker.example:2555")
	p.ticket.raw = [32]byte(unhex(t, rid.Input["token_hex"], 32))
	a.Equal(unhex(t, rid.Input["broker_id_hex"], 32), id[:])
	text, err := p.link()
	p.discard()
	a.NoError(err)
	link, err = V3TestParseBroker(text, now)
	a.NoError(err)
	got, err = link.Register(now, false, endpoint, dep, id)
	a.NoError(err)
	a.Equal(unhex(t, rid.Expected["rid_hex"], 32), got.RID[:])
	for _, v := range []any{link, &link, got, &got, target, &target, original} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", v))
		a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
		raw, err := json.Marshal(v)
		a.NoError(err)
		a.Equal(`"[redacted]"`, string(raw))
	}
}

func TestV3BrokerShare(t *testing.T) {
	a := require.New(t)
	dep, id, endpoint := brokerDeployment(t)
	now := testTime().start.Add(800 * time.Millisecond)
	hard := now.Add(3599 * time.Second)
	for _, expiry := range []uint64{0, epoch, epoch + 86401, ^uint64(0)} {
		_, err := V3TestIssueBroker(now, hard, expiry, endpoint, [32]byte{})
		a.ErrorIs(err, ErrLifetime)
	}
	_, err := V3TestIssueBroker(now, now.Add(100*time.Millisecond), epoch+100, endpoint, [32]byte{})
	a.ErrorIs(err, ErrExpired)
	offer, err := V3TestIssueBroker(now, hard, epoch+86400, endpoint, [32]byte{})
	a.NoError(err)
	copyOfOffer := offer
	defer offer.Discard()
	_, err = offer.Destination(now)
	a.ErrorIs(err, ErrLink)
	sent, err := offer.Register(now, true, endpoint, dep, id)
	a.NoError(err)
	a.Equal(uint64(hard.Unix()), sent.Expiry)
	a.Zero(sent.Instance)
	a.NotZero(sent.Attempt)
	a.True(copyOfOffer.Attempt() == sent.Attempt)
	_, err = copyOfOffer.Register(now, true, endpoint, dep, id)
	a.ErrorIs(err, ErrLink)
	instance := [16]byte{9}
	const expiry = epoch + 1200
	_, err = offer.Share(now, sent.Clock, instance, expiry)
	a.ErrorIs(err, ErrAcceptance)
	a.NoError(sent.Clock.Bind(now, instance, expiry))
	clone, err := StartWindow(now, epoch, sent.Expiry)
	a.NoError(err)
	a.NoError(clone.Bind(now, instance, expiry))
	for _, bad := range []struct {
		clock    Window
		instance [16]byte
		expiry   uint64
	}{
		{clone, instance, expiry}, {sent.Clock, [16]byte{10}, expiry}, {sent.Clock, instance, expiry + 1},
	} {
		raw, err := offer.Share(now, bad.clock, bad.instance, bad.expiry)
		a.ErrorIs(err, ErrAcceptance)
		a.Empty(raw)
	}
	raw, err := offer.Share(now, sent.Clock, instance, expiry)
	a.NoError(err)
	again, err := copyOfOffer.Share(now.Add(time.Second), sent.Clock, instance, expiry)
	a.NoError(err)
	a.True(raw == again)
	copied, err := V3TestParseBroker(raw, now)
	a.NoError(err)
	dial := copied
	goal, err := dial.Destination(now)
	a.NoError(err)
	a.Zero(goal.Inviter)
	req, err := dial.Register(now.Add(time.Minute), false, endpoint, dep, id)
	a.NoError(err)
	a.True(sent.RID == req.RID)
	a.True(copied.Attempt() == req.Attempt)
	a.False(sent.Attempt == req.Attempt)
	a.EqualValues(expiry, req.Expiry)
	a.Equal(instance, req.Instance)
	a.Zero(copied.state.ticket)
	_, err = copied.Register(now, false, endpoint, dep, id)
	a.ErrorIs(err, ErrLink)
	copyOfOffer.Discard()
	a.Zero(offer.state.ticket)
	_, err = offer.Share(now, sent.Clock, instance, expiry)
	a.ErrorIs(err, ErrAcceptance)
	a.True(sent.Clock.Matches(epoch, expiry, instance))
	_, err = req.Clock.Until(time.Unix(expiry, 0))
	a.ErrorIs(err, ErrExpired)
}

func TestV3BrokerInvitationFailure(t *testing.T) {
	a := require.New(t)
	now := testTime().start
	dep, id, endpoint := brokerDeployment(t)
	other := testPayload(t, "udp://example.org:2555").endpoint
	relay := testPayload(t, "tls://relay:443")
	s, err := relay.link()
	a.NoError(err)
	_, err = V3TestParseBroker(s, now)
	a.ErrorIs(err, ErrLink)
	_, err = V3TestIssueBroker(now, now.Add(time.Minute), epoch+120, relay.endpoint, [32]byte{})
	a.ErrorIs(err, ErrLink)
	link := testPayload(t, "udp://broker.example:2555")
	s, err = link.link()
	a.NoError(err)
	wrong := id
	wrong[31]++
	for _, bad := range []struct {
		at      time.Time
		issue   bool
		addr    serviceaddr.Endpoint
		dep     attest.PublicIdentity
		service [32]byte
		cause   error
	}{
		{now, true, endpoint, dep, id, ErrLink},
		{now, false, other, dep, id, ErrLink},
		{now, false, endpoint, dep, wrong, ErrLink},
		{now, false, endpoint, attest.PublicIdentity{}, id, ErrLink},
		{now.Add(600 * time.Second), false, endpoint, dep, id, ErrExpired},
		{now.Add(-time.Millisecond), false, endpoint, dep, id, ErrClock},
	} {
		imported, err := V3TestParseBroker(s, now)
		a.NoError(err)
		v, err := imported.Register(bad.at, bad.issue, bad.addr, bad.dep, bad.service)
		a.ErrorIs(err, bad.cause)
		a.Zero(v)
		a.Zero(imported.state.ticket)
		_, err = imported.Destination(now)
		a.ErrorIs(err, ErrLink)
		_, err = imported.Register(now, false, endpoint, dep, id)
		a.ErrorIs(err, ErrLink)
	}
}
