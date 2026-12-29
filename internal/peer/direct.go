package peer

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Only explicitly arranged TCP and fresh service invitations may
// request recovery or clear a suspension. The listener compares the
// authenticated generations even on a wrong-mode request.
type explicitCheck struct {
	approve func(context.Context, comparison, approvalKind) error
	before  peerstate.PairRevision
	refusal uint64
	mode    requestMode
}

type approvalKind byte

const (
	clearSuspension approvalKind = iota + 1
	approveRecovery
)

type directOptions struct {
	pins         peerpin.Owner
	verify       verifier
	approve      func(context.Context, comparison, approvalKind) error
	prior        sessionID
	expected     expectations
	denyFallback bool
	recovery     bool
	recheck      bool
}

type directResult struct {
	records
	id      sessionID
	outcome outcome
	reason  reason
}

// A replacement can invalidate a pending comparison even if it was
// addressed to an empty slot. Serialize its approval with retirement.
type directPins struct {
	peerpin.Owner
	x *setup
}

func (p directPins) Commit(
	ctx context.Context, before peerpin.Revision, id attest.PublicIdentity,
) (peerpin.Revision, error) {
	x := p.x
	x.owner.book.mu.Lock()
	defer x.owner.book.mu.Unlock()
	if err := x.live(); err != nil {
		return peerpin.Revision{}, err
	}
	return p.Owner.Commit(ctx, before, id)
}

func (p directOptions) policy(x *setup) policy {
	o := x.owner
	before := x.pin
	return policy{pair: x.start, key: o.book.key, original: &before,
		pins: directPins{x.pins, x}, path: path{expected: p.expected},
		verify: func(ctx context.Context, c comparison) error {
			o.book.mu.Lock()
			x.candidate = c.candidate
			err := x.live()
			o.book.mu.Unlock()
			if err != nil {
				return err
			}
			return p.verify(ctx, c)
		},
	}
}

func (p directOptions) approveFor(v *verified, blocked bool) error {
	var kind approvalKind
	switch {
	case v.h.side == listener && v.req.mode == wantRecovery ||
		v.h.side == dialer && p.recovery:
		if !p.recovery {
			return ErrOutcome
		}
		kind = approveRecovery
	case blocked && (v.h.side == listener && v.req.mode == wantNew ||
		v.h.side == dialer && p.prior == ""):
		if !p.recheck {
			return ErrOutcome
		}
		kind = clearSuspension
	default:
		return nil
	}
	if p.approve == nil {
		return ErrOutcome
	}
	if err := peerpin.CheckContext(v.ctx); err != nil {
		return err
	}
	q := comparison{local: v.key.Identity(), candidate: v.pin.Identity,
		contact: v.pin.Contact, side: v.h.side, pinned: true}
	if err := p.approve(v.ctx, q, kind); err != nil {
		return err
	}
	return peerpin.CheckContext(v.ctx)
}

// Require finite caller budgets for the private TCP path. Keep the
// first-frame clock separate from the parent setup deadline.
func (o *localOwner) dialDirect(
	ctx context.Context, address string, p directOptions,
) (result directResult, err error) {
	end, ok := ctx.Deadline()
	if !ok || p.verify == nil || p.recovery && p.prior != "" ||
		p.recovery && p.recheck {
		return result, ErrState
	}
	x, err := o.beginFor(ctx, dialer, p.prior, p.denyFallback, p.pins)
	if err != nil {
		return result, err
	}
	return x.dial(address, p, end)
}

func (x *setup) dial(
	address string, p directOptions, end time.Time,
) (result directResult, err error) {
	if err := x.enter(); err != nil {
		return result, errors.Join(err, x.abandon())
	}
	defer x.owner.drivers.Done()
	var wire *net.TCPConn
	var ok bool
	var stop func() bool
	defer func() {
		if stop != nil {
			stop()
		}
		err = errors.Join(err, x.abandon())
		if err != nil && wire != nil {
			if result.recordState != nil {
				result.interrupt()
				result = directResult{}
			}
			_ = wire.Close()
		}
	}()
	// policy.start includes all locally knowable constraints and
	// consumes the one-shot start ticket before connecting.
	pending, first, err := p.policy(x).start(x.ctx)
	if err != nil {
		return result, err
	}
	defer pending.discard()
	conn, err := (&net.Dialer{}).DialContext(x.ctx, "tcp", address)
	if err != nil {
		return result, err
	}
	handoff := time.Now()
	wire, ok = conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return result, ErrState
	}
	stop = context.AfterFunc(x.ctx, func() { _ = wire.Close() })
	v, err := directResponder(pending, wire, first, handoff, end)
	if err != nil {
		return result, err
	}
	defer v.h.discard()
	result, err = x.dialVerified(v, stream{wire}, p)
	if err != nil {
		return result, err
	}
	if !stop() {
		return result, context.Canceled
	}
	stop = nil
	if err := peerpin.CheckContext(x.ctx); err != nil {
		return result, err
	}
	return result, wire.SetDeadline(time.Time{})
}

func directResponder(
	a *pending, conn net.Conn, first []byte, handoff, end time.Time,
) (*verified, error) {
	return framedResponder(a, stream{conn}, first, handoff, end)
}

func framedResponder(
	a *pending, w carrier, first []byte, handoff, end time.Time,
) (*verified, error) {
	cutoff := handoff.Add(waitBudget)
	if end.Before(cutoff) {
		cutoff = end
	}
	if err := peerDeadline(w, cutoff); err != nil {
		return nil, err
	}
	// KCP can accept an immediate write even with an expired deadline.
	if now := time.Now(); now.Before(handoff) || !now.Before(cutoff) {
		return nil, context.DeadlineExceeded
	}
	if err := peerpin.CheckContext(a.ctx); err != nil {
		return nil, err
	}
	return responderFrames(a, w, first, func() error {
		if !time.Now().Before(cutoff) {
			return context.DeadlineExceeded
		}
		return peerDeadline(w, end)
	})
}

// The first inbound hello is complete only after RFC007 framing and
// validation. Transition before reading any bytes of ResponderAuth.
func responderFrames(
	a *pending, w carrier, first []byte, validated func() error,
) (*verified, error) {
	if err := writeFrame(w, first); err != nil {
		return nil, err
	}
	server, err := w.readFrame(exactFrame(serverSize))
	if err != nil {
		return nil, err
	}
	h, err := a.client.complete(server)
	if err != nil {
		return nil, err
	}
	if err := validated(); err != nil {
		h.discard()
		return nil, err
	}
	layout, err := frameLayout(responderAuth)
	if err != nil {
		h.discard()
		return nil, err
	}
	proof, err := w.readFrame(exactFrame(layout.wireSize()))
	if err != nil {
		h.discard()
		return nil, err
	}
	return a.authenticate(a.ctx, h, responderAuth, proof)
}

func (x *setup) dialVerified(
	v *verified, w carrier, p directOptions,
) (directResult, error) {
	var zero directResult
	blocked, err := x.arm(v)
	if err != nil {
		return zero, err
	}
	if err := p.approveFor(v, blocked); err != nil {
		return zero, err
	}
	req, err := x.request(p.recovery)
	if err != nil {
		return zero, err
	}
	auth, err := v.initiate(req)
	if err != nil {
		return zero, err
	}
	// Signing can race a change to this peer's selected attempt.
	x.owner.book.mu.Lock()
	err = x.live()
	x.owner.book.mu.Unlock()
	if err != nil {
		return zero, err
	}
	if v.path.broker || x.start.firstOnly || x.paired != nil ||
		x.explicit != nil {
		if err := checkRevision(v.ctx, v.pins, v.pin, v.key); err != nil {
			return zero, err
		}
	}
	if err := writeFrame(w, auth); err != nil {
		return zero, err
	}
	layout, err := frameLayout(confirm)
	if err != nil {
		return zero, err
	}
	raw, err := w.readFrame(exactFrame(layout.wireSize()))
	if err != nil {
		return zero, err
	}
	got, err := v.h.open(confirm, raw)
	if err != nil {
		return zero, err
	}
	d := got.decision
	if d.reason == genericRejection {
		return refused(d)
	}
	res, err := x.compare(v, p.recovery || blocked && p.recheck)
	if err != nil {
		return zero, err
	}
	if !req.permitsSuccess(d) || res == peerstate.Restricted {
		return refused(d)
	}
	id, err := v.h.tentativeID()
	if err != nil {
		return zero, err
	}
	if err := x.reserve(v, id); err != nil {
		return zero, err
	}
	r, err := v.activate(w, x)
	if err != nil {
		return zero, err
	}
	return directResult{records: r, id: id, outcome: d.outcome}, nil
}

func refused(d decision) (directResult, error) {
	if d.outcome == busy {
		return directResult{outcome: busy}, peerstate.ErrBusy
	}
	if d.outcome == stop {
		return directResult{outcome: stop, reason: d.reason}, ErrOutcome
	}
	return directResult{}, ErrOutcome
}
