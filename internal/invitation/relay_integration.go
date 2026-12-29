//go:build kamune_v3_integration

package invitation

import (
	"context"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

// A serialized relay client owns one link from import or issuance
// through registration. Only the inviter retains the bearer to share.
// Copies never fork the clock or permit another registration.
type V3TestRelayLink struct {
	secret
	state *relayLink
}

type relayLink struct {
	clock Window
	payload
	opened bool
}

// The caller has already checked both proofs and deployment trust.
// Generate the entire route here, including on approved replacement.
func V3TestIssueRelay(
	now time.Time, expiry uint64, endpoint serviceaddr.Endpoint,
	inviter [32]byte,
) (V3TestRelayLink, error) {
	var zero V3TestRelayLink
	if !testing.Testing() || endpoint.Transport() == 0 ||
		endpoint.Transport() == serviceaddr.UDP {
		return zero, ErrLink
	}
	l := lifetime{uint64(now.Unix()), expiry}
	w, err := StartWindow(now, l.created, l.expiry)
	if err != nil {
		return zero, err
	}
	ticket, err := freshToken()
	if err != nil {
		return zero, err
	}
	defer clear(ticket.raw[:])
	return V3TestRelayLink{state: &relayLink{
		clock: w, payload: payload{
			window: l, endpoint: endpoint, inviter: inviter, ticket: ticket,
		},
	}}, nil
}

type V3TestRelayDestination struct {
	secret
	Until    time.Time
	Endpoint serviceaddr.Endpoint
	Inviter  [32]byte
}

// Parse once before setup. Do not expose the credential to endpoint
// selection or use either fingerprint as approval.
func V3TestParseRelay(
	text string, now time.Time,
) (V3TestRelayLink, V3TestRelayDestination, error) {
	return V3TestImportRelay(context.Background(), text, now)
}

func V3TestImportRelay(
	ctx context.Context, text string, now time.Time,
) (V3TestRelayLink, V3TestRelayDestination, error) {
	var zero V3TestRelayLink
	var dest V3TestRelayDestination
	if !testing.Testing() {
		return zero, dest, ErrLink
	}
	p, d, err := imported(ctx, text, now)
	defer p.discard()
	if err != nil {
		return zero, dest, err
	}
	if p.endpoint.Transport() == serviceaddr.UDP {
		return zero, dest, ErrLink
	}
	w := Window{d: d}
	end, err := w.Until(now)
	if err != nil {
		return zero, dest, err
	}
	dest = V3TestRelayDestination{
		Endpoint: p.endpoint, Inviter: p.inviter, Until: end,
	}
	return V3TestRelayLink{state: &relayLink{payload: p, clock: w}}, dest, nil
}

func (b V3TestRelayLink) Open(
	now time.Time, endpoint serviceaddr.Endpoint, id attest.PublicIdentity,
	service [32]byte, mode relaywire.Mode,
) (relaywire.Register, Window, error) {
	var zero relaywire.Register
	s := b.state
	if s == nil || s.opened {
		return zero, Window{}, ErrLink
	}
	s.opened = true
	keep := false
	defer func() {
		if !keep {
			b.Discard()
		}
	}()
	fp, err := id.DeploymentFingerprint()
	if err != nil || s.endpoint != endpoint || endpoint.Digest() != fp {
		return zero, Window{}, ErrLink
	}
	want, err := id.RelayServiceID()
	if err != nil || service != want {
		return zero, Window{}, ErrLink
	}
	if _, err = s.clock.Until(now); err != nil {
		return zero, Window{}, err
	}
	r := relaywire.Register{
		Token: relaywire.Token{Value: s.ticket.raw}, Mode: mode, Use: relaywire.Once,
		Instance: s.instance, Created: s.window.created, Expiry: s.window.expiry,
	}
	if !r.Valid() {
		return zero, Window{}, ErrLink
	}
	keep = mode == relaywire.Create
	return r, s.clock, nil
}

// Only the registered listener can export its authenticated binding.
func (b V3TestRelayLink) Share(
	now time.Time, w Window, instance [16]byte, expiry uint64,
) (string, error) {
	s := b.state
	if s == nil || !s.opened || s.clock != w || instance == [16]byte{} ||
		!w.Matches(s.window.created, expiry, instance) {
		return "", ErrAcceptance
	}
	if _, err := w.Until(now); err != nil {
		return "", err
	}
	p := s.payload
	defer p.discard()
	p.window.expiry, p.instance = expiry, instance
	return p.link()
}

func (b V3TestRelayLink) Discard() {
	if s := b.state; s != nil {
		*s = relayLink{opened: true}
	}
}
