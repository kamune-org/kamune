//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

type brokerSecret struct{}

func (brokerSecret) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted]"))
}

func (brokerSecret) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

func (brokerSecret) MarshalText() ([]byte, error) {
	return []byte("[redacted]"), nil
}

// Copies share one transfer. The setup ticket identifies exactly one
// store, target and attempt. A listener uses its existing authority.
type BrokerOrder struct {
	brokerSecret
	order *brokerOrder
}

type brokerOrder struct {
	brokerSecret
	issuer   *brokerAuthority
	stop     context.CancelFunc
	setup    BrokerSetup
	link     invitation.BrokerLink
	expected attest.PublicIdentity
	endpoint serviceaddr.Endpoint
	inviter  [32]byte
	used     atomic.Bool
}

// Attempt identifies the exact registration before the broker sees it.
// The digest is an independent constraint on dial orders only. These
// immutable fields neither retain the bearer nor permit another use.
func (o BrokerOrder) Attempt() (invitation.Attempt, [32]byte) {
	if o.order == nil {
		return invitation.Attempt{}, [32]byte{}
	}
	return o.order.link.Attempt(), o.order.inviter
}

// Close outside the protocol locks, including on failed setup. Once
// consumed, disposal belongs exclusively to the receiving owner.
func (o BrokerOrder) Close() {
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
func (b Brokers) Redeem(
	ctx context.Context, selected BrokerTarget,
	provisioned, expected attest.PublicIdentity, text string,
) (BrokerSetup, BrokerOrder, error) {
	var noSetup BrokerSetup
	var zero BrokerOrder
	if b.store == nil {
		return noSetup, zero, ErrOwner
	}
	if selected.Automatic || selected.Role != Dial {
		return noSetup, zero, ErrServiceTrust
	}
	link, err := invitation.ImportBroker(ctx, text, time.Now())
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
		return noSetup, zero, ErrServiceTrust
	}
	if expected != (attest.PublicIdentity{}) {
		digest, err := expected.PeerFingerprint()
		if err != nil || digest != goal.Inviter {
			return noSetup, zero, ErrServiceTrust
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
	return setup, BrokerOrder{order: &brokerOrder{
		stop: stop, setup: setup, link: link, expected: expected,
		endpoint: route, inviter: goal.Inviter,
	}}, nil
}

// Discovery requires its own flow. A link may constrain the selected
// deployment but cannot start discovery, enroll it or replace a pin.
func (s *profileStore) checkImport(
	ticket *serviceTicket, inviter [32]byte,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.trust.pending[ticket]
	if p == nil || p.action == 0 || p.want.pin == (attest.PublicIdentity{}) {
		return ErrServiceTrust
	}
	self, err := s.key.Identity().PeerFingerprint()
	if err != nil || self == inviter {
		return ErrServiceTrust
	}
	return s.serviceCheck(p.ctx)
}

// IssueFor ties a local listener order to the same open owner that
// will verify the peer. A matching deployment or signer alone cannot
// transfer authority between stores. Issue repeats the live checks.
func (b Brokers) IssueFor(
	a BrokerAuthority, ch BrokerChannel,
	id [32]byte, expiry uint64,
) (BrokerOrder, error) {
	if b.store == nil || a.active == nil ||
		a.active.gate != &b.store.trust.gate {
		return BrokerOrder{}, ErrGrant
	}
	return a.Issue(ch, id, expiry)
}

// Issue only on explicit request. The channel owner checks idle and
// usage limits immediately before this call and again before Use.
func (a BrokerAuthority) Issue(
	ch BrokerChannel, id [32]byte, expiry uint64,
) (BrokerOrder, error) {
	var zero BrokerOrder
	if ch.Role != Listen {
		return zero, ErrGrant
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
	link, err := invitation.IssueBroker(at, hard, expiry, endpoint, inviter)
	if err != nil {
		return zero, err
	}
	if _, err = a.Decide(ch, id); err != nil {
		link.Discard()
		return zero, err
	}
	return BrokerOrder{order: &brokerOrder{
		issuer: b, endpoint: endpoint, link: link,
	}}, nil
}

// Only the issuer receives a share capability. Only the dialer has
// an inviter constraint. Keep any complete identity separately.
type BrokerUse struct {
	brokerSecret
	Share    invitation.BrokerLink
	Expected attest.PublicIdentity
	Request  invitation.BrokerRegistration
	Inviter  [32]byte
	Dial     bool
}

// Use after the final channel transfer. No store calls from this
// point through the locked record handoff. Even a failed attempt
// consumes the order. Only retries of its existing handle can repeat.
func (a BrokerAuthority) Use(
	ch BrokerChannel, id [32]byte, order BrokerOrder,
) (BrokerUse, error) {
	var zero BrokerUse
	q, b := order.order, a.active
	if q == nil || !q.used.CompareAndSwap(false, true) {
		return zero, ErrRequest
	}
	keep := false
	defer func() {
		if !keep {
			q.link.Discard()
		}
	}()
	if b == nil || b.setup == nil {
		return zero, ErrGrant
	}
	listen := ch.Role == Listen
	if listen {
		if q.issuer != b {
			return zero, ErrGrant
		}
	} else if ch.Role != Dial || q.setup.ticket != b.setup ||
		b.target.address != q.endpoint.Address() {
		return zero, ErrGrant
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
	out := BrokerUse{Request: req}
	if listen {
		out.Share = q.link
		keep = true
	} else {
		out.Dial = true
		out.Inviter, out.Expected = q.inviter, q.expected
	}
	return out, nil
}
