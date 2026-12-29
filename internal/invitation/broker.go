//go:build !kamune_v3_profile || kamune_v3_integration

package invitation

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/brokerrid"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

// BrokerLink holds a single use for the client. Copies
// share consumption and erasure. The caller owns it exclusively until
// transfer to a serialized registration. No token crosses this API.
type BrokerLink struct {
	secret
	state   *brokerLink
	attempt Attempt
}

// Attempt is immutable and survives erasure of the bearer.
func (b BrokerLink) Attempt() Attempt { return b.attempt }

type brokerLink struct {
	clock Window
	payload
	issuing, used bool
}

// BrokerTarget is for local preflight only. The inviter digest
// is always present, even when all its bytes are zero.
type BrokerTarget struct {
	secret
	Until    time.Time
	Endpoint serviceaddr.Endpoint
	Inviter  [32]byte
}

// BrokerRegistration carries only the input to one Register.
// Keep the same Clock while waiting, retrying and processing replies.
type BrokerRegistration struct {
	secret
	Clock           Window
	Attempt         Attempt
	Created, Expiry uint64
	RID             [32]byte
	Instance        [16]byte
}

// IssueBroker requires a verified listener, its immutable endpoint
// and its own active peer fingerprint. The client clock started at the
// first Confirm. Check the requested UTC range before clamping by age.
func IssueBroker(
	now, hard time.Time, expiry uint64,
	endpoint serviceaddr.Endpoint, inviter [32]byte,
) (BrokerLink, error) {
	var zero BrokerLink
	if endpoint.Transport() != serviceaddr.UDP {
		return zero, ErrLink
	}
	l, err := (lifetime{uint64(now.Unix()), expiry}).capAt(now, maximum, hard)
	if err != nil {
		return zero, err
	}
	w, err := StartWindow(now, l.created, l.expiry)
	if err != nil {
		return zero, err
	}
	ticket, err := freshToken()
	if err != nil {
		return zero, err
	}
	defer clear(ticket.raw[:])
	return BrokerLink{attempt: newAttempt(), state: &brokerLink{
		payload: payload{
			endpoint: endpoint, window: l, ticket: ticket, inviter: inviter,
		},
		clock: w, issuing: true,
	}}, nil
}

func ImportBroker(
	ctx context.Context, text string, now time.Time,
) (BrokerLink, error) {
	var zero BrokerLink
	p, d, err := imported(ctx, text, now)
	defer p.discard()
	if err != nil {
		return zero, err
	}
	if p.endpoint.Transport() != serviceaddr.UDP {
		return zero, ErrLink
	}
	s := &brokerLink{payload: p, clock: Window{d: d}}
	return BrokerLink{attempt: newAttempt(), state: s}, nil
}

// Destination does not disclose a routing credential or grant trust.
func (b BrokerLink) Destination(
	now time.Time,
) (BrokerTarget, error) {
	s := b.state
	if s == nil || s.issuing || s.used {
		return BrokerTarget{}, ErrLink
	}
	end, err := s.clock.Until(now)
	if err != nil {
		b.Discard()
		return BrokerTarget{}, err
	}
	return BrokerTarget{
		Endpoint: s.endpoint, Inviter: s.inviter, Until: end,
	}, nil
}

// Register is invoked only by the verified service owner. Require the
// original endpoint, full role-specific service ID and deployment pin.
// Never pass the dial token to the retry machinery.
func (b BrokerLink) Register(
	now time.Time, listen bool, endpoint serviceaddr.Endpoint,
	deployment attest.PublicIdentity, service [32]byte,
) (BrokerRegistration, error) {
	var zero BrokerRegistration
	s := b.state
	if s == nil || s.used || b.attempt == (Attempt{}) {
		return zero, ErrLink
	}
	s.used = true
	keep := false
	defer func() {
		if !keep {
			b.Discard()
		}
	}()
	if s.issuing != listen || s.endpoint != endpoint {
		return zero, ErrLink
	}
	dp, err := deployment.DeploymentFingerprint()
	if err != nil || dp != endpoint.Digest() {
		return zero, ErrLink
	}
	id, err := deployment.BrokerServiceID()
	if err != nil || id != service {
		return zero, ErrLink
	}
	if _, err = s.clock.Until(now); err != nil {
		return zero, err
	}
	rid, ok := brokerrid.Derive(&s.ticket.raw, id)
	if !ok {
		return zero, ErrLink
	}
	defer clear(rid[:])
	keep = listen
	return BrokerRegistration{
		Attempt: b.attempt, RID: rid, Instance: s.instance, Clock: s.clock,
		Created: s.window.created, Expiry: s.window.expiry,
	}, nil
}

// Share serializes only an authenticated binding on this exact clock.
// The owner must also authorize the live handle and lease at release.
func (b BrokerLink) Share(
	now time.Time, w Window, instance [16]byte, expiry uint64,
) (string, error) {
	s := b.state
	if s == nil || !s.issuing || !s.used || s.clock != w ||
		instance == [16]byte{} || !w.Matches(s.window.created, expiry, instance) {
		return "", ErrAcceptance
	}
	if _, err := w.Until(now); err != nil {
		return "", err
	}
	p := s.payload
	defer p.discard()
	p.instance, p.window.expiry = instance, expiry
	return p.link()
}

// Discard erases every alias. An already transferred Window can still
// bound a committed result which is in flight when the lease ends.
func (b BrokerLink) Discard() {
	if s := b.state; s != nil {
		*s = brokerLink{used: true}
	}
}
