//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"context"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Relays and Brokers share the same installation revisions and
// revocation gate. Neither service role can approve the other role.
type V3Relays struct{ store *v3Store }

func (o V3Owner) Relays() V3Relays {
	if o.CheckBrokerOwner() != nil {
		return V3Relays{}
	}
	return V3Relays{o.Brokers.store}
}

type V3RelayTarget struct {
	Review       *V3ServiceReview
	Address      serviceaddr.Address
	Installation servicepin.Installation
	Mode         relaywire.Mode
	Automatic    bool
}

func (t V3RelayTarget) target() (v3ServiceTarget, error) {
	var op v3Operation
	switch t.Mode {
	case relaywire.Create:
		op = v3Listen
	case relaywire.Join:
		op = v3Dial
	default:
		return v3ServiceTarget{}, ErrV3ServiceTrust
	}
	return v3ServiceTarget{address: t.Address, ref: t.Installation,
		role: serviceaddr.Relay, operation: op, automatic: t.Automatic}, nil
}

type V3RelaySetup struct{ setup *v3RelaySetup }

type v3RelaySetup struct {
	origin     V3RelayOrigin
	advertised V3RelayOrigin
	epoch      <-chan struct{}
	store      *v3Store
	ticket     *v3Ticket
	stop       context.CancelFunc
	link       invitation.V3RelayLink
	expiry     uint64
	inviter    [32]byte
	mu         sync.Mutex // import erasure and opening
}

func (x V3RelaySetup) Cancel() {
	if s := x.setup; s != nil {
		s.store.cancelRequest(s.ticket)
		if s.stop != nil {
			s.stop()
		}
		s.mu.Lock()
		s.link.Discard()
		s.mu.Unlock()
	}
}

// Begin reserves a reusable route. Only Issue can request a fresh
// invitation. Only Redeem can supply an imported one-time credential.
func (b V3Relays) Begin(
	ctx context.Context, t V3RelayTarget, prior attest.PublicIdentity,
) (V3RelaySetup, error) {
	var zero V3RelaySetup
	if b.store == nil {
		return zero, ErrV3Owner
	}
	target, err := t.target()
	if err != nil {
		return zero, err
	}
	p := v3Provision{verified: v3Expectation{pin: prior}}
	ticket, err := b.store.startService(ctx, target, p)
	if err != nil {
		return zero, err
	}
	if err := t.Review.bind(b.store, ticket); err != nil {
		return zero, err
	}
	return V3RelaySetup{&v3RelaySetup{store: b.store, ticket: ticket}}, nil
}

func (b V3Relays) Issue(
	ctx context.Context, t V3RelayTarget, prior attest.PublicIdentity,
	expiry uint64,
) (V3RelaySetup, error) {
	return b.IssueAt(ctx, t, prior, expiry, nil)
}

// IssueAt can advertise a second verified address of this installation.
// The registration itself always uses the original local endpoint.
func (b V3Relays) IssueAt(
	ctx context.Context, t V3RelayTarget, prior attest.PublicIdentity,
	expiry uint64, advertised *V3RelayOrigin,
) (V3RelaySetup, error) {
	if t.Automatic || t.Mode != relaywire.Create || expiry == 0 {
		return V3RelaySetup{}, ErrV3ServiceTrust
	}
	if t.Review != nil && t.Review.replace {
		if advertised != nil {
			return V3RelaySetup{}, ErrV3ServiceTrust
		}
		q, err := b.Replace(ctx, t, prior, expiry)
		if err != nil {
			return V3RelaySetup{}, err
		}
		x, err := b.Approve(q, prior)
		if err != nil {
			return V3RelaySetup{}, err
		}
		if err := t.Review.bind(b.store, x.setup.ticket); err != nil {
			return V3RelaySetup{}, err
		}
		return x, nil
	}
	if advertised != nil {
		if b.store == nil || advertised.revision == nil {
			return V3RelaySetup{}, ErrV3ServiceTrust
		}
		_, err := advertised.address(ctx, b.store, t.Installation, prior)
		if err != nil {
			return V3RelaySetup{}, err
		}
	}
	x, err := b.Begin(ctx, t, prior)
	if err == nil {
		x.setup.expiry = expiry
		if advertised != nil {
			x.setup.advertised = *advertised
		}
	}
	return x, err
}

func (b V3Relays) Redeem(
	ctx context.Context, t V3RelayTarget,
	prior, expected attest.PublicIdentity, text string,
) (V3RelaySetup, error) {
	var zero V3RelaySetup
	if t.Automatic || t.Mode != relaywire.Join {
		return zero, ErrV3ServiceTrust
	}
	link, dest, err := invitation.V3ImportRelay(ctx, text, time.Now())
	if err != nil {
		return zero, err
	}
	ctx, stop := context.WithDeadline(ctx, dest.Until)
	keep := false
	defer func() {
		if !keep {
			link.Discard()
			stop()
		}
	}()
	ep, err := t.Address.Shared(dest.Endpoint.Digest())
	if err != nil || ep != dest.Endpoint {
		return zero, ErrV3ServiceTrust
	}
	if expected != (attest.PublicIdentity{}) {
		d, err := expected.PeerFingerprint()
		if err != nil || d != dest.Inviter {
			return zero, ErrV3ServiceTrust
		}
	}
	t.Address = ep.Address()
	x, err := b.Begin(ctx, t, prior)
	if err != nil {
		return zero, err
	}
	s := x.setup
	if err = s.store.checkImport(s.ticket, dest.Inviter); err != nil {
		x.Cancel()
		return zero, err
	}
	s.stop, s.link, s.inviter = stop, link, dest.Inviter
	keep = true
	return x, nil
}

// A prompt owns no carrier. Approval can only create a new ticket
// bound to the original endpoint and independently compared pin.
type V3RelayQuestion struct {
	store  *v3Store
	q      v3Question
	expiry uint64
}

func (q V3RelayQuestion) Candidate() attest.PublicIdentity {
	return q.q.candidate
}

func (q V3RelayQuestion) Cancel() {
	if q.store != nil {
		q.store.cancelRequest(q.q.ticket)
	}
}

func (b V3Relays) Replace(
	ctx context.Context, t V3RelayTarget, id attest.PublicIdentity,
	expiry uint64,
) (V3RelayQuestion, error) {
	var zero V3RelayQuestion
	if b.store == nil {
		return zero, ErrV3Owner
	}
	if t.Mode != relaywire.Create || expiry == 0 {
		return zero, ErrV3ServiceTrust
	}
	target, err := t.target()
	if err != nil {
		return zero, err
	}
	q, err := b.store.askReplacement(ctx, target, id)
	if err != nil {
		return zero, err
	}
	return V3RelayQuestion{b.store, q, expiry}, nil
}

func (b V3Relays) Approve(
	q V3RelayQuestion, compared attest.PublicIdentity,
) (V3RelaySetup, error) {
	var zero V3RelaySetup
	if b.store == nil || q.store != b.store {
		return zero, ErrV3Owner
	}
	t, err := b.store.approveService(q.q, compared)
	if err != nil {
		return zero, err
	}
	return V3RelaySetup{&v3RelaySetup{
		store: b.store, ticket: t, expiry: q.expiry,
	}}, nil
}

type V3RelayExchange struct {
	wire     context.Context
	setup    *v3RelaySetup
	target   v3ServiceTarget
	expected attest.PublicIdentity
}

// Claim before dialing. The caller opens precisely Key under the
// original setup budget. Loss is irrevocable even during a store wait.
func (x V3RelaySetup) Claim(
	lost <-chan struct{},
) (V3RelayExchange, error) {
	var zero V3RelayExchange
	s := x.setup
	if s == nil {
		return zero, ErrV3Owner
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	p := s.store.trust.pending[s.ticket]
	if p == nil || p.phase != v3Handshake || p.pathDone != nil {
		return zero, ErrV3Request
	}
	if p.target.role != serviceaddr.Relay || lost == nil ||
		servicePathLost(lost) || p.target.automatic && !p.before.Associated() {
		s.store.retireRequest(s.ticket)
		return zero, ErrV3ServiceTrust
	}
	if err := s.store.recheckRequest(p); err != nil {
		s.store.retireRequest(s.ticket)
		return zero, err
	}
	p.pathDone = lost
	return V3RelayExchange{p.ctx, s, p.target, p.want.pin}, nil
}

// The local credential scope can only narrow an already authorized
// selection. Neither discovery nor an imported dp supplies this pin.
func (x V3RelayExchange) AllowsAccess(scope serviceaddr.Endpoint) bool {
	if x.expected == (attest.PublicIdentity{}) ||
		x.Key() != scope.Address().Key() {
		return false
	}
	digest, err := x.expected.DeploymentFingerprint()
	return err == nil && digest == scope.Digest()
}

func (x V3RelayExchange) WireContext() context.Context { return x.wire }
func (x V3RelayExchange) Key() serviceaddr.Key {
	return x.target.address.Key()
}

func (x V3RelayExchange) Mode() relaywire.Mode {
	if x.target.operation == v3Listen {
		return relaywire.Create
	}
	return relaywire.Join
}
