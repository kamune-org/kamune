//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// One coordinator shared by all contact views of a test store. Only
// the opaque mark and attempt can cross into the UDP path table.
type V3TestBrokerPeers struct {
	routingSecret
	peers  *brokerPeers
	choice *checkChoice
}

type brokerPeers struct {
	pins    peerpin.Owner
	owner   *localOwner
	mark    *byte
	pending chan struct{}
	ledger  engine.V3TestLedger
	brokers engine.V3TestBrokers
	pairing bool
}

const maxBrokerSetups = 256

func V3TestOpenBrokerPeers(
	ctx context.Context, store engine.V3TestOwner,
) (V3TestBrokerPeers, error) {
	return openBrokerPeers(ctx, store, false)
}

// V3TestOpenPairingBrokerPeers enables only the core pairing route on
// verified first chats. This local choice expresses no consent and is
// immutable across all orders of the same open owner.
func V3TestOpenPairingBrokerPeers(
	ctx context.Context, store engine.V3TestOwner,
) (V3TestBrokerPeers, error) {
	return openBrokerPeers(ctx, store, true)
}

func openBrokerPeers(
	ctx context.Context, store engine.V3TestOwner, pairing bool,
) (V3TestBrokerPeers, error) {
	var zero V3TestBrokerPeers
	if err := store.CheckBrokerOwner(); err != nil {
		return zero, err
	}
	o, err := newLocalOwner(ctx, store.Key, store.Pins, store.Ledger, time.Minute)
	if err != nil {
		return zero, err
	}
	return V3TestBrokerPeers{peers: &brokerPeers{
		pins: store.Pins, owner: o, mark: new(byte),
		brokers: store.Brokers, ledger: store.Ledger,
		pending: make(chan struct{}, maxBrokerSetups), pairing: pairing,
	}}, nil
}

// A view carries the exact contact through service selection, retries
// and verification. Copies share the identity, budgets and shutdown.
func (p V3TestBrokerPeers) ForContact(
	ref peerpin.Contact,
) (V3TestBrokerPeers, error) {
	if p.peers == nil {
		return V3TestBrokerPeers{}, ErrState
	}
	view := *p.peers
	ledger, pins, err := view.ledger.ForContact(ref)
	if err != nil {
		return V3TestBrokerPeers{}, err
	}
	view.ledger, view.pins = ledger, pins
	return V3TestBrokerPeers{peers: &view}, nil
}

func (p V3TestBrokerPeers) Close() error {
	if p.peers == nil {
		return ErrState
	}
	return p.peers.owner.shutdown()
}

// The verifier receives the two complete identities only after both
// proofs, Finished, path constraints and current contact policy.
type V3TestBrokerComparison struct {
	routingSecret
	Local, Candidate attest.PublicIdentity
	Contact          peerpin.Contact
	Role             V3TestBrokerRole
	Pinned           bool
}

type V3TestBrokerVerifier func(context.Context, V3TestBrokerComparison) error

// One peer order is separate from the consumable bearer. Copies share
// one handshake. Cancellation after transfer cannot interrupt a chat.
type V3TestPeerOrder struct {
	routingSecret
	q *brokerPeerOrder
}

type brokerPeerOrder struct {
	routingSecret
	x        *setup
	peers    *brokerPeers
	verify   V3TestBrokerVerifier
	attempt  invitation.Attempt
	expected attest.PublicIdentity
	inviter  [32]byte
	used     atomic.Bool
}

func (p V3TestBrokerPeers) acquire(
	ctx context.Context, verify V3TestBrokerVerifier,
) error {
	b := p.peers
	if _, ok := ctx.Deadline(); !ok || !testing.Testing() ||
		b == nil || verify == nil {
		return ErrState
	}
	select {
	case b.pending <- struct{}{}:
	default:
		return ErrAdmission
	}
	return nil
}

func (p V3TestBrokerPeers) setup(
	ctx context.Context, side role, verify V3TestBrokerVerifier,
) (*setup, error) {
	if err := p.acquire(ctx, verify); err != nil {
		return nil, err
	}
	b := p.peers
	x, err := b.owner.beginFor(ctx, side, "", true, b.pins)
	if err != nil {
		<-b.pending
		return nil, err
	}
	if err := x.enter(); err != nil {
		<-b.pending
		return nil, errors.Join(err, x.abandon())
	}
	return x, nil
}

func (p V3TestBrokerPeers) begin(
	ctx context.Context, side role, expected attest.PublicIdentity,
	verify V3TestBrokerVerifier,
) (*brokerPeerOrder, error) {
	x, err := p.setup(ctx, side, verify)
	if err != nil {
		return nil, err
	}
	b := p.peers
	q := &brokerPeerOrder{x: x, peers: b, verify: verify, expected: expected}
	if err := p.choice.bind(x); err != nil {
		q.finish()
		return nil, err
	}
	x.start.firstOnly = x.explicit == nil
	x.start.allowFirstPair = b.pairing
	if id := x.pin.Identity; id != (attest.PublicIdentity{}) {
		if expected != (attest.PublicIdentity{}) && expected != id {
			q.finish()
			return nil, ErrPeerKeyMismatch
		}
		q.expected = id
	}
	if q.expected == b.owner.book.key.Identity() {
		q.finish()
		return nil, ErrSelfConnection
	}
	if err := q.check(ctx, q.expected); err != nil {
		q.finish()
		return nil, err
	}
	return q, nil
}

func (q *brokerPeerOrder) seal(
	order engine.V3TestBrokerOrder, err error,
) (V3TestPeerOrder, engine.V3TestBrokerOrder, error) {
	if err == nil {
		q.attempt, q.inviter = order.Attempt()
		if q.attempt == (invitation.Attempt{}) {
			err = ErrAssociation
		} else {
			err = q.check(q.x.ctx, q.expected)
		}
	}
	if err != nil {
		order.Close()
		q.finish()
		return V3TestPeerOrder{}, engine.V3TestBrokerOrder{}, err
	}
	// Drain unused tickets independently of the registration lifetime.
	q.drainOnCancel()
	return V3TestPeerOrder{q: q}, order, nil
}

func (p V3TestBrokerPeers) Issue(
	ctx context.Context, a engine.V3TestBrokerAuthority,
	channel engine.V3TestBrokerChannel, service [32]byte, expiry uint64,
	expected attest.PublicIdentity, verify V3TestBrokerVerifier,
) (V3TestPeerOrder, engine.V3TestBrokerOrder, error) {
	q, err := p.begin(ctx, listener, expected, verify)
	if err != nil {
		return V3TestPeerOrder{}, engine.V3TestBrokerOrder{}, err
	}
	return q.seal(q.peers.brokers.IssueFor(a, channel, service, expiry))
}

func (p V3TestBrokerPeers) Redeem(
	ctx context.Context, target engine.V3TestBrokerTarget,
	deployment, expected attest.PublicIdentity, text string,
	verify V3TestBrokerVerifier,
) (V3TestPeerOrder, engine.V3TestBrokerSetup, engine.V3TestBrokerOrder, error) {
	var zero engine.V3TestBrokerSetup
	q, err := p.begin(ctx, dialer, expected, verify)
	if err != nil {
		return V3TestPeerOrder{}, zero, engine.V3TestBrokerOrder{}, err
	}
	setup, order, err := q.redeem(target, deployment, text)
	ticket, order, err := q.seal(order, err)
	if err != nil {
		return V3TestPeerOrder{}, zero, engine.V3TestBrokerOrder{}, err
	}
	return ticket, setup, order, nil
}

// The import cutoff ends at match acceptance. The peer retains
// only the original caller budget and its own handshake clocks.
// Use this setup's child so owner shutdown cancels the import too.
func (q *brokerPeerOrder) redeem(
	target engine.V3TestBrokerTarget, deployment attest.PublicIdentity,
	text string,
) (engine.V3TestBrokerSetup, engine.V3TestBrokerOrder, error) {
	return q.peers.brokers.Redeem(
		q.x.ctx, target, deployment, q.expected, text,
	)
}

// Use the original setup context for the broker registration wait.
// It is canceled on owner shutdown and at peer handoff. Never use it
// to govern a shared channel or an established connection.
func (o V3TestPeerOrder) PendingContext() (context.Context, error) {
	q := o.q
	if q == nil || q.used.Load() {
		return nil, ErrAssociation
	}
	if err := q.check(q.x.ctx, q.expected); err != nil {
		return nil, err
	}
	return q.x.ctx, nil
}

func (o V3TestPeerOrder) Cancel() {
	if q := o.q; q != nil {
		q.x.cancel()
		q.unused()
	}
}

func (q *brokerPeerOrder) drainOnCancel() {
	context.AfterFunc(q.x.ctx, q.unused)
}

func (q *brokerPeerOrder) unused() {
	if q.used.CompareAndSwap(false, true) {
		q.finish()
	}
}

func (q *brokerPeerOrder) finish() {
	_ = q.release()
}

func (q *brokerPeerOrder) release() error {
	err := q.x.abandon()
	<-q.peers.pending
	q.x.owner.drivers.Done()
	return err
}

// Read the original contact and the current relationship together.
// Losing first enrollment is a stale ticket, never an owner fault.
// Do not allocate a pairing slot for an unverified candidate.
func (q *brokerPeerOrder) check(
	ctx context.Context, candidate attest.PublicIdentity,
) error {
	b := q.x.owner.book
	b.mu.Lock()
	defer b.mu.Unlock()
	return q.checkLocked(ctx, q.x.pin, candidate)
}

func (q *brokerPeerOrder) checkLocked(
	ctx context.Context, pin peerpin.Revision, candidate attest.PublicIdentity,
) error {
	x := q.x
	if err := x.live(); err != nil {
		return err
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return err
	}
	if x.paired != nil {
		if pin != x.pin || candidate != q.expected || candidate != pin.Identity {
			return ErrPeerKeyMismatch
		}
		return x.checkPaired(ctx)
	}
	if c := x.explicit; c != nil {
		if pin != x.pin || candidate != q.expected || candidate != pin.Identity {
			return ErrPeerKeyMismatch
		}
		before := c.before
		if x.resolved {
			before = x.plan.Before
		}
		return x.owner.read(pin, func(l *peerstate.Ledger) error {
			if revision(l, candidate) != before {
				return ErrPairStale
			}
			return nil
		})
	}
	if candidate != (attest.PublicIdentity{}) {
		if pin.Number != 0 && pin.Identity != candidate ||
			q.expected != (attest.PublicIdentity{}) && q.expected != candidate {
			return ErrPeerKeyMismatch
		}
		x.candidate = candidate
		if s := x.owner.book.peers[candidate]; s != nil {
			s.reap()
			if x.start.revision < s.changed {
				return ErrPairStale
			}
		}
	}
	var paired bool
	err := q.peers.ledger.InspectContact(pin, func(l *peerstate.Ledger) error {
		if r := l.Peers[candidate]; r != nil {
			paired = r.Generation != (peerstate.Generation{}) || r.Blocked()
		}
		return nil
	})
	switch {
	case errors.Is(err, ErrPinChanged):
		return err
	case err != nil:
		return x.owner.fence(err)
	case paired:
		return ErrOutcome
	}
	if err := x.live(); err != nil {
		return err
	}
	return peerpin.CheckContext(ctx)
}

// Snapshot may advance only through this attempt's independent commit.
// Never resnapshot a newly enrolled pin in an existing handshake.
func (q *brokerPeerOrder) Snapshot(
	ctx context.Context,
) (peerpin.Revision, error) {
	x := q.x
	x.owner.book.mu.Lock()
	defer x.owner.book.mu.Unlock()
	if c := x.explicit; c != nil && c.refusal != 0 {
		if err := x.suspendedRefusal(ctx, c.before, c.refusal); err != nil {
			return peerpin.Revision{}, err
		}
		return x.pin, nil
	}
	if x.paired != nil && x.paired.refusal != 0 {
		if err := x.checkRefusal(ctx); err != nil {
			return peerpin.Revision{}, err
		}
		return x.pin, nil
	}
	id := x.pin.Identity
	if x.pin.Number == 0 {
		id = q.expected
	}
	if err := q.checkLocked(ctx, x.pin, id); err != nil {
		return peerpin.Revision{}, err
	}
	return x.pin, nil
}

func (q *brokerPeerOrder) Commit(
	ctx context.Context, before peerpin.Revision, candidate attest.PublicIdentity,
) (peerpin.Revision, error) {
	x := q.x
	x.owner.book.mu.Lock()
	defer x.owner.book.mu.Unlock()
	if before != x.pin {
		return peerpin.Revision{}, ErrPinChanged
	}
	if err := q.checkLocked(ctx, before, candidate); err != nil {
		return peerpin.Revision{}, err
	}
	if x.paired != nil || x.explicit != nil {
		// The existing complete pin is the only permitted identity.
		return before, nil
	}
	pin, err := x.pins.Commit(ctx, before, candidate)
	if err != nil {
		return peerpin.Revision{}, err
	}
	x.pin = pin
	return pin, nil
}

func (q *brokerPeerOrder) compare(ctx context.Context, c comparison) error {
	if err := q.check(ctx, c.candidate); err != nil {
		return err
	}
	return q.verify(ctx, V3TestBrokerComparison{
		Local: c.local, Candidate: c.candidate, Contact: c.contact,
		Role: V3TestBrokerRole(c.side), Pinned: c.pinned,
	})
}

func (q *brokerPeerOrder) policy(p path) policy {
	return policy{
		key: q.x.owner.book.key, pins: q, pair: q.x.start,
		verify: q.compare, path: p,
	}
}
