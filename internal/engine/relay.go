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
type Relays struct{ store *profileStore }

func (o Owner) Relays() Relays {
	if o.CheckBrokerOwner() != nil {
		return Relays{}
	}
	return Relays{o.Brokers.store}
}

type RelayTarget struct {
	Review       *ServiceReview
	Address      serviceaddr.Address
	Installation servicepin.Installation
	Mode         relaywire.Mode
	Automatic    bool
}

func (t RelayTarget) target() (serviceTarget, error) {
	var op serviceOperation
	switch t.Mode {
	case relaywire.Create:
		op = roleListen
	case relaywire.Join:
		op = roleDial
	default:
		return serviceTarget{}, ErrServiceTrust
	}
	return serviceTarget{address: t.Address, ref: t.Installation,
		role: serviceaddr.Relay, operation: op, automatic: t.Automatic}, nil
}

type RelaySetup struct{ setup *relaySetup }

type relaySetup struct {
	origin     RelayOrigin
	advertised RelayOrigin
	epoch      <-chan struct{}
	store      *profileStore
	ticket     *serviceTicket
	stop       context.CancelFunc
	link       invitation.RelayLink
	expiry     uint64
	inviter    [32]byte
	mu         sync.Mutex // import erasure and opening
}

func (x RelaySetup) Cancel() {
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
func (b Relays) Begin(
	ctx context.Context, t RelayTarget, prior attest.PublicIdentity,
) (RelaySetup, error) {
	var zero RelaySetup
	if b.store == nil {
		return zero, ErrOwner
	}
	target, err := t.target()
	if err != nil {
		return zero, err
	}
	p := provision{verified: expectation{pin: prior}}
	ticket, err := b.store.startService(ctx, target, p)
	if err != nil {
		return zero, err
	}
	if err := t.Review.bind(b.store, ticket); err != nil {
		return zero, err
	}
	return RelaySetup{&relaySetup{store: b.store, ticket: ticket}}, nil
}

func (b Relays) Issue(
	ctx context.Context, t RelayTarget, prior attest.PublicIdentity,
	expiry uint64,
) (RelaySetup, error) {
	return b.IssueAt(ctx, t, prior, expiry, nil)
}

// IssueAt can advertise a second verified address of this installation.
// The registration itself always uses the original local endpoint.
func (b Relays) IssueAt(
	ctx context.Context, t RelayTarget, prior attest.PublicIdentity,
	expiry uint64, advertised *RelayOrigin,
) (RelaySetup, error) {
	if t.Automatic || t.Mode != relaywire.Create || expiry == 0 {
		return RelaySetup{}, ErrServiceTrust
	}
	if t.Review != nil && t.Review.replace {
		if advertised != nil {
			return RelaySetup{}, ErrServiceTrust
		}
		q, err := b.Replace(ctx, t, prior, expiry)
		if err != nil {
			return RelaySetup{}, err
		}
		x, err := b.Approve(q, prior)
		if err != nil {
			return RelaySetup{}, err
		}
		if err := t.Review.bind(b.store, x.setup.ticket); err != nil {
			return RelaySetup{}, err
		}
		return x, nil
	}
	if advertised != nil {
		if b.store == nil || advertised.revision == nil {
			return RelaySetup{}, ErrServiceTrust
		}
		_, err := advertised.address(ctx, b.store, t.Installation, prior)
		if err != nil {
			return RelaySetup{}, err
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

func (b Relays) Redeem(
	ctx context.Context, t RelayTarget,
	prior, expected attest.PublicIdentity, text string,
) (RelaySetup, error) {
	var zero RelaySetup
	if t.Automatic || t.Mode != relaywire.Join {
		return zero, ErrServiceTrust
	}
	link, dest, err := invitation.ImportRelay(ctx, text, time.Now())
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
		return zero, ErrServiceTrust
	}
	if expected != (attest.PublicIdentity{}) {
		d, err := expected.PeerFingerprint()
		if err != nil || d != dest.Inviter {
			return zero, ErrServiceTrust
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
type RelayQuestion struct {
	store  *profileStore
	q      serviceQuestion
	expiry uint64
}

func (q RelayQuestion) Candidate() attest.PublicIdentity {
	return q.q.candidate
}

func (q RelayQuestion) Cancel() {
	if q.store != nil {
		q.store.cancelRequest(q.q.ticket)
	}
}

func (b Relays) Replace(
	ctx context.Context, t RelayTarget, id attest.PublicIdentity,
	expiry uint64,
) (RelayQuestion, error) {
	var zero RelayQuestion
	if b.store == nil {
		return zero, ErrOwner
	}
	if t.Mode != relaywire.Create || expiry == 0 {
		return zero, ErrServiceTrust
	}
	target, err := t.target()
	if err != nil {
		return zero, err
	}
	q, err := b.store.askReplacement(ctx, target, id)
	if err != nil {
		return zero, err
	}
	return RelayQuestion{b.store, q, expiry}, nil
}

func (b Relays) Approve(
	q RelayQuestion, compared attest.PublicIdentity,
) (RelaySetup, error) {
	var zero RelaySetup
	if b.store == nil || q.store != b.store {
		return zero, ErrOwner
	}
	t, err := b.store.approveService(q.q, compared)
	if err != nil {
		return zero, err
	}
	return RelaySetup{&relaySetup{
		store: b.store, ticket: t, expiry: q.expiry,
	}}, nil
}

type RelayExchange struct {
	wire     context.Context
	setup    *relaySetup
	target   serviceTarget
	expected attest.PublicIdentity
}

// Claim before dialing. The caller opens precisely Key under the
// original setup budget. Loss is irrevocable even during a store wait.
func (x RelaySetup) Claim(
	lost <-chan struct{},
) (RelayExchange, error) {
	var zero RelayExchange
	s := x.setup
	if s == nil {
		return zero, ErrOwner
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	p := s.store.trust.pending[s.ticket]
	if p == nil || p.phase != handshake || p.pathDone != nil {
		return zero, ErrRequest
	}
	if p.target.role != serviceaddr.Relay || lost == nil ||
		servicePathLost(lost) || p.target.automatic && !p.before.Associated() {
		s.store.retireRequest(s.ticket)
		return zero, ErrServiceTrust
	}
	if err := s.store.recheckRequest(p); err != nil {
		s.store.retireRequest(s.ticket)
		return zero, err
	}
	p.pathDone = lost
	return RelayExchange{p.ctx, s, p.target, p.want.pin}, nil
}

// The local credential scope can only narrow an already authorized
// selection. Neither discovery nor an imported dp supplies this pin.
func (x RelayExchange) AllowsAccess(scope serviceaddr.Endpoint) bool {
	if x.expected == (attest.PublicIdentity{}) ||
		x.Key() != scope.Address().Key() {
		return false
	}
	digest, err := x.expected.DeploymentFingerprint()
	return err == nil && digest == scope.Digest()
}

func (x RelayExchange) WireContext() context.Context { return x.wire }
func (x RelayExchange) Key() serviceaddr.Key {
	return x.target.address.Key()
}

func (x RelayExchange) Mode() relaywire.Mode {
	if x.target.operation == roleListen {
		return relaywire.Create
	}
	return relaywire.Join
}
