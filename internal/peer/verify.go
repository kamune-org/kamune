package peer

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var (
	ErrVerification = errors.New("peer verification failed")
	ErrPinChanged   = peerpin.ErrChanged
)

// Approval of this specific identity grants no pairing or recovery rights.
type comparison struct {
	local, candidate attest.PublicIdentity
	contact          peerpin.Contact
	side             role
	pinned           bool
}

type verifier func(context.Context, comparison) error

type policy struct {
	original *peerpin.Revision
	pins     peerpin.Owner
	verify   verifier
	pair     *pairStart
	key      peercred.Key
	path     path
}

// Each pending attempt belongs to one serial handshake driver.
type pending struct {
	ctx    context.Context
	client *pendingHello
	server *handshake
	slot   *slot
	before peerpin.Revision
	policy
}

// A verified pin still needs a revision check at local attachment. Store
// and pairing policy must authorize any session decision independently.
type verified struct {
	ctx     context.Context
	h       *handshake
	slot    *slot
	claimed *atomic.Bool
	pair    *pairStart
	key     peercred.Key
	pins    peerpin.Owner
	pin     peerpin.Revision
	path    path
	req     request
}

func (p policy) prepare(ctx context.Context, side role) (*pending, error) {
	if err := peerpin.CheckContext(ctx); err != nil {
		return nil, err
	}
	if p.verify == nil || p.pins == nil {
		return nil, ErrVerification
	}
	before, err := p.pins.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !before.ValidFor(p.key) || p.original != nil && *p.original != before {
		return nil, ErrPinChanged
	}
	if err := p.pair.claim(p.key, before); err != nil {
		return nil, err
	}
	if before.Identity != (attest.PublicIdentity{}) {
		p.path = p.path.withPeers(before.Identity)
	}
	if err := p.path.preflight(side, p.key.Identity()); err != nil {
		return nil, err
	}
	return &pending{ctx: ctx, policy: p, before: before}, nil
}

func (p policy) start(ctx context.Context) (*pending, []byte, error) {
	a, err := p.prepare(ctx, dialer)
	if err != nil {
		return nil, nil, err
	}
	c, first, err := startHello()
	if err != nil {
		return nil, nil, err
	}
	a.client = c
	return a, first, nil
}

func (p policy) respond(
	ctx context.Context, hello *parsedHello,
) (*pending, []byte, []byte, error) {
	a, err := p.prepare(ctx, listener)
	if err != nil {
		return nil, nil, nil, err
	}
	s, second, err := hello.respond()
	if err != nil {
		return nil, nil, nil, err
	}
	proof, err := s.seal(responderAuth, p.key, request{}, decision{})
	if err != nil {
		return nil, nil, nil, err
	}
	a.server = s
	return a, second, proof, nil
}

func (a *pending) discard() {
	if a.client != nil {
		a.client.discard()
	}
	if a.server != nil {
		a.server.discard()
	}
	*a = pending{}
}

func (a *pending) acceptResponder(
	server, proof []byte,
) (*verified, error) {
	defer a.discard()
	if a.client == nil {
		return nil, ErrState
	}
	h, err := a.client.complete(server)
	if err != nil {
		return nil, err
	}
	return a.authenticate(a.ctx, h, responderAuth, proof)
}

func (a *pending) acceptInitiator(
	wire []byte,
) (*verified, error) {
	defer a.discard()
	if a.server == nil {
		return nil, ErrState
	}
	h := a.server
	a.server = nil
	return a.authenticate(a.ctx, h, initiatorAuth, wire)
}

// Consume the proven identity directly. No independently supplied peer
// or caller assertion of proof can be substituted at the verifier gate.
func (a *pending) authenticate(
	ctx context.Context, h *handshake, kind byte, wire []byte,
) (_ *verified, err error) {
	defer func() {
		if err != nil {
			h.discard()
		}
	}()
	got, err := h.open(kind, wire)
	if err != nil {
		return nil, err
	}
	end := time.Now().Add(verifyBudget)
	if a.slot != nil {
		end, err = a.slot.admitProof()
		if err != nil {
			return nil, err
		}
	}
	vctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	local := a.key.Identity()
	if err := a.path.check(h.side, local, got.identity); err != nil {
		return nil, err
	}
	if err := checkRevision(vctx, a.pins, a.before, a.key); err != nil {
		return nil, err
	}
	q := comparison{
		local: local, candidate: got.identity, side: h.side,
		contact: a.before.Contact, pinned: a.before.Identity == got.identity,
	}
	// The verifier must honor cancellation. Only this attempt can
	// consume its synchronous result. It never gets a storage handle.
	if err := a.verify(vctx, q); err != nil {
		return nil, errors.Join(ErrVerification, err)
	}
	if err := peerpin.CheckContext(vctx); err != nil {
		return nil, errors.Join(ErrVerification, err)
	}
	pin, err := a.pins.Commit(vctx, a.before, got.identity)
	if err != nil {
		return nil, err
	}
	if !pin.ValidFor(a.key) || pin.Scope != a.before.Scope ||
		pin.Contact != a.before.Contact || pin.Identity != got.identity ||
		(q.pinned && pin != a.before) ||
		(!q.pinned && pin.Number <= a.before.Number) {
		return nil, ErrPinChanged
	}
	if err := peerpin.CheckContext(vctx); err != nil {
		return nil, err
	}
	if a.slot != nil {
		if err := a.slot.approved(); err != nil {
			return nil, err
		}
	}
	return &verified{
		ctx: ctx, h: h, slot: a.slot, claimed: new(atomic.Bool),
		key: a.key, pin: pin, pins: a.pins,
		path: a.path, req: got.request, pair: a.pair,
	}, nil
}

func checkRevision(
	ctx context.Context, pins peerpin.Owner, pin peerpin.Revision,
	key peercred.Key,
) error {
	current, err := pins.Snapshot(ctx)
	if err != nil {
		return err
	}
	if current != pin || !pin.ValidFor(key) {
		return ErrPinChanged
	}
	return peerpin.CheckContext(ctx)
}

// Only a verified dialer may construct InitiatorAuth. Pair state must
// have authorized the request and armed any required durable check first.
func (v *verified) initiate(r request) ([]byte, error) {
	if err := checkRevision(v.ctx, v.pins, v.pin, v.key); err != nil {
		v.h.discard()
		return nil, err
	}
	return v.h.seal(initiatorAuth, v.key, r, decision{})
}

// Check the accepted pin again before issuing a decision, including
// after any reservation work. The owner must repeat the check atomically
// with attachment. This step does not authorize a session on its own.
func (v *verified) reply(
	d decision, reserve func(sessionID) error, write func([]byte) (int, error),
) error {
	if err := checkRevision(v.ctx, v.pins, v.pin, v.key); err != nil {
		v.h.discard()
		return err
	}
	if write == nil {
		v.h.discard()
		return ErrState
	}
	return v.h.reply(d, reserve, func(wire []byte) (int, error) {
		if err := checkRevision(v.ctx, v.pins, v.pin, v.key); err != nil {
			return 0, err
		}
		return write(wire)
	})
}
