//go:build kamune_v3_integration

package engine

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

type testBrokerSecret struct{}

func (testBrokerSecret) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted]"))
}

func (testBrokerSecret) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

func (testBrokerSecret) MarshalText() ([]byte, error) {
	return []byte("[redacted]"), nil
}

// Copies share one transfer. The setup ticket identifies exactly one
// store, target and attempt. A listener uses its existing authority.
type V3TestBrokerOrder struct {
	testBrokerSecret
	order *testBrokerOrder
}

type testBrokerOrder struct {
	testBrokerSecret
	issuer   *testBrokerAuthority
	stop     context.CancelFunc
	setup    V3TestBrokerSetup
	link     invitation.V3TestBrokerLink
	expected attest.PublicIdentity
	endpoint serviceaddr.Endpoint
	inviter  [32]byte
	used     atomic.Bool
}

// Attempt identifies the exact registration before the broker sees it.
// The digest is an independent constraint on dial orders only. These
// immutable fields neither retain the bearer nor permit another use.
func (o V3TestBrokerOrder) Attempt() (invitation.Attempt, [32]byte) {
	if o.order == nil {
		return invitation.Attempt{}, [32]byte{}
	}
	return o.order.link.Attempt(), o.order.inviter
}

// Close outside the protocol locks, including on failed setup. Once
// consumed, disposal belongs exclusively to the receiving owner.
func (o V3TestBrokerOrder) Close() {
	q := o.order
	if q == nil {
		return
	}
	if q.used.CompareAndSwap(false, true) {
		q.link.Discard()
	}
	if q.stop != nil {
		q.stop()
	}
	q.setup.Cancel()
}

// The caller explicitly selects the installation and may supply an
// independently verified full deployment and an expected complete peer.
// Neither identity is approved by the invitation.
func (b V3TestBrokers) Redeem(
	ctx context.Context, selected V3TestBrokerTarget,
	provisioned, expected attest.PublicIdentity, text string,
) (V3TestBrokerSetup, V3TestBrokerOrder, error) {
	var noSetup V3TestBrokerSetup
	var zero V3TestBrokerOrder
	if !testing.Testing() || b.store == nil {
		return noSetup, zero, ErrV3TestOnly
	}
	if selected.Automatic || selected.Role != V3TestDial {
		return noSetup, zero, ErrV3ServiceTrust
	}
	link, err := invitation.V3TestImportBroker(ctx, text, time.Now())
	if err != nil {
		return noSetup, zero, err
	}
	owned := true
	defer func() {
		if owned {
			link.Discard()
		}
	}()
	goal, err := link.Destination(time.Now())
	if err != nil {
		return noSetup, zero, err
	}
	route, err := selected.Address.Shared(goal.Endpoint.Digest())
	if err != nil || route != goal.Endpoint {
		return noSetup, zero, ErrV3ServiceTrust
	}
	if expected != (attest.PublicIdentity{}) {
		digest, err := expected.PeerFingerprint()
		if err != nil || digest != goal.Inviter {
			return noSetup, zero, ErrV3ServiceTrust
		}
	}
	// Preserve the imported constraint throughout the real exchange.
	selected.Address = route.Address()
	setupCtx, stop := context.WithDeadline(ctx, goal.Until)
	setup, err := b.Begin(setupCtx, selected, provisioned)
	if err != nil {
		stop()
		return noSetup, zero, err
	}
	if err = b.store.checkImport(setup.ticket, goal.Inviter); err == nil {
		_, err = link.Destination(time.Now())
	}
	if err != nil {
		stop()
		setup.Cancel()
		return noSetup, zero, err
	}
	owned = false
	return setup, V3TestBrokerOrder{order: &testBrokerOrder{
		stop: stop, setup: setup, link: link, expected: expected,
		endpoint: route, inviter: goal.Inviter,
	}}, nil
}

// Discovery requires its own flow. A link may constrain the selected
// deployment but cannot start discovery, enroll it or replace a pin.
func (s *v3Store) checkImport(ticket *v3Ticket, inviter [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[ticket]
	if p == nil || p.action == 0 || p.want.pin == (attest.PublicIdentity{}) {
		return ErrV3ServiceTrust
	}
	self, err := s.key.Identity().PeerFingerprint()
	if err != nil || self == inviter {
		return ErrV3ServiceTrust
	}
	return s.serviceCheck(p.ctx)
}

// IssueFor ties a local listener order to the same open owner that
// will verify the peer. A matching deployment or signer alone cannot
// transfer authority between stores. Issue repeats the live checks.
func (b V3TestBrokers) IssueFor(
	a V3TestBrokerAuthority, ch V3TestBrokerChannel,
	id [32]byte, expiry uint64,
) (V3TestBrokerOrder, error) {
	if !testing.Testing() || b.store == nil || a.active == nil ||
		a.active.gate != &b.store.trust.gate {
		return V3TestBrokerOrder{}, ErrV3Grant
	}
	return a.Issue(ch, id, expiry)
}

// Issue only on explicit request. The channel owner checks idle and
// usage limits immediately before this call and again before Use.
func (a V3TestBrokerAuthority) Issue(
	ch V3TestBrokerChannel, id [32]byte, expiry uint64,
) (V3TestBrokerOrder, error) {
	var zero V3TestBrokerOrder
	if ch.Role != V3TestListen {
		return zero, ErrV3Grant
	}
	if _, err := a.Decide(ch, id); err != nil {
		return zero, err
	}
	b := a.active
	dp, err := ch.Identity.DeploymentFingerprint()
	if err != nil {
		return zero, err
	}
	endpoint, err := b.target.address.Shared(dp)
	if err != nil {
		return zero, err
	}
	inviter, err := b.signer.Identity().PeerFingerprint()
	if err != nil {
		return zero, err
	}
	at, err := a.Decide(ch, id)
	if err != nil {
		return zero, err
	}
	hard := ch.First.Add(time.Duration(ch.Age) * time.Second)
	link, err := invitation.V3TestIssueBroker(at, hard, expiry, endpoint, inviter)
	if err != nil {
		return zero, err
	}
	if _, err = a.Decide(ch, id); err != nil {
		link.Discard()
		return zero, err
	}
	return V3TestBrokerOrder{order: &testBrokerOrder{
		issuer: b, endpoint: endpoint, link: link,
	}}, nil
}

// Only the issuer receives a share capability. Only the dialer has
// an inviter constraint. Keep any complete identity separately.
type V3TestBrokerUse struct {
	testBrokerSecret
	Share    invitation.V3TestBrokerLink
	Expected attest.PublicIdentity
	Request  invitation.V3TestBrokerRegistration
	Inviter  [32]byte
	Dial     bool
}

// Use after the final channel transfer. No store calls from this
// point through the locked record handoff. Even a failed attempt
// consumes the order. Only retries of its existing handle can repeat.
func (a V3TestBrokerAuthority) Use(
	ch V3TestBrokerChannel, id [32]byte, order V3TestBrokerOrder,
) (V3TestBrokerUse, error) {
	var zero V3TestBrokerUse
	q, b := order.order, a.active
	if q == nil || !q.used.CompareAndSwap(false, true) {
		return zero, ErrV3Request
	}
	keep := false
	defer func() {
		if !keep {
			q.link.Discard()
		}
	}()
	if b == nil || b.setup == nil {
		return zero, ErrV3Grant
	}
	listen := ch.Role == V3TestListen
	if listen {
		if q.issuer != b {
			return zero, ErrV3Grant
		}
	} else if ch.Role != V3TestDial || q.setup.ticket != b.setup ||
		b.target.address != q.endpoint.Address() {
		return zero, ErrV3Grant
	}
	now, err := a.Decide(ch, id)
	if err != nil {
		return zero, err
	}
	req, err := q.link.Register(now, listen, q.endpoint, ch.Identity, id)
	if err != nil {
		return zero, err
	}
	defer clear(req.RID[:])
	if _, err = a.Decide(ch, id); err != nil {
		return zero, err
	}
	out := V3TestBrokerUse{Request: req}
	if listen {
		out.Share = q.link
		keep = true
	} else {
		out.Dial = true
		out.Inviter, out.Expected = q.inviter, q.expected
	}
	return out, nil
}
