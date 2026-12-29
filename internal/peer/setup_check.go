package peer

import (
	"errors"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// With a verified independent pin, arm before disclosure or comparison.
// The return value requests separate local consent for a blocked New.
// No user callback runs inside the transaction.
func (x *setup) arm(v *verified) (bool, error) {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if x.armed || v == nil || v.h == nil || v.h.side != x.side ||
		v.pair != x.start || !x.start.used.Load() ||
		v.pin.Scope != o.book.scope || !v.pin.ValidFor(o.book.key) ||
		v.pin.Contact != x.pin.Contact || x.pin.Number != 0 && x.pin != v.pin {
		return false, ErrPinChanged
	}
	x.pin, x.slot = v.pin, v.slot
	if err := x.current(); err != nil {
		return false, err
	}
	var blocked bool
	err := o.edit(x.pin, func(l *peerstate.Ledger) error {
		if p := x.paired; p != nil && !p.permits(l.Peers[x.pin.Identity]) {
			return ErrPairStale
		}
		before := revision(l, x.pin.Identity)
		if x.explicit != nil && x.explicit.before != before ||
			x.plan.Requested != "" && x.plan.Before != before {
			return ErrPairStale
		}
		x.plan.Before = before
		if before.Generation == (peerstate.Generation{}) {
			return nil
		}
		r := l.Peers[x.pin.Identity]
		blocked = r.Blocked()
		var err error
		x.check, err = r.Arm(before)
		return err
	})
	if err != nil {
		return false, err
	}
	if x.side == listener {
		// This authenticated field is already available during a
		// local approval prompt. Consult it in collision checks.
		x.received = v.h.req.generation
	}
	x.armed = true
	return blocked, nil
}

// Call immediately on the verified request or authenticated non-generic
// Confirm. No success, refusal, context or deadline check may skip a
// current mismatch. A generic placeholder goes to abandon instead.
func (x *setup) compare(
	v *verified, approved bool,
) (peerstate.Resolution, error) {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if !x.armed || x.resolved || v.pair != x.start || v.pin != x.pin ||
		v.h.side != x.side || v.h.next != confirm && x.side == listener ||
		v.h.next != confirm+1 && x.side == dialer {
		return 0, ErrState
	}
	if err := x.current(); err != nil {
		return 0, err
	}
	if x.paired != nil {
		// Paired paths confer no recovery or clearance rights.
		approved = false
	}
	h := v.h
	remote := h.req.generation
	if x.side == dialer {
		if h.result.reason == genericRejection {
			return 0, ErrOutcome
		}
		remote = h.result.generation
	}
	x.received = remote
	x.plan.Received = peerstate.Generation(remote)
	if x.side == listener {
		x.plan.Mode = peerstate.Mode(h.req.mode)
	}
	var result peerstate.Resolution
	approvedNew := approved && h.req.mode == wantNew &&
		(x.side == listener || h.result.outcome == newSession)
	hadPair := x.plan.Before.Generation != (peerstate.Generation{})
	err := o.edit(x.pin, func(l *peerstate.Ledger) error {
		if revision(l, x.pin.Identity) != x.plan.Before {
			return ErrPairStale
		}
		if !hadPair {
			result = peerstate.Agreement
			if remote != (generation{}) {
				result = peerstate.Disagreement
			}
			return nil
		}
		r := l.Peers[x.pin.Identity]
		if p := x.paired; p != nil && !p.permits(r) {
			return ErrPairStale
		}
		var err error
		result, x.plan.Clearance, err = r.Compare(
			x.check, x.plan.Received, approvedNew,
		)
		if err != nil {
			return err
		}
		x.plan.Before = r.PairRevision
		if result != peerstate.AwaitAttachment {
			x.check = peerstate.Check{}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	x.resolved = true
	if result == peerstate.Disagreement {
		x.plan.ApprovedRecovery = approved && h.checkedRecovery()
		if hadPair {
			var adopt *verified
			if x.plan.ApprovedRecovery {
				adopt = v
			}
			if err := o.book.invalidate(x.pin.Identity, adopt); err != nil {
				_ = o.book.invalidate(x.pin.Identity, nil)
				o.cancelPeer(x.pin.Identity, x)
				return 0, err
			}
			o.cancelPeer(x.pin.Identity, x)
			if x.paired != nil && x.side == listener {
				// Only this Stop may use the post-suspension revision.
				x.paired.refusal = o.book.slot(x.pin.Identity).changed
			}
			if x.explicit != nil && x.side == listener && !x.plan.ApprovedRecovery {
				x.explicit.refusal = o.book.slot(x.pin.Identity).changed
			}
		}
	}
	return result, nil
}

// The caller supplies only local intent. Derive all generation and ID
// fields from the actual checked state.
func (x *setup) request(recoveryApproved bool) (request, error) {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if x.side != dialer || !x.armed || x.resolved {
		return request{}, ErrState
	}
	if err := x.live(); err != nil {
		return request{}, err
	}
	if q := x.explicit; q != nil && (x.plan.Requested != "" ||
		(q.mode == wantRecovery) != recoveryApproved) {
		return request{}, ErrOutcome
	}
	if x.start.firstOnly && (x.plan.Requested != "" || recoveryApproved ||
		x.plan.Before.Generation != (peerstate.Generation{})) {
		return request{}, ErrOutcome
	}
	if p := x.paired; p != nil && (recoveryApproved || x.plan.Before != p.before ||
		x.plan.Requested == "" && !p.permitsNew() ||
		x.plan.Requested != "" && !p.permitsPrior(x)) {
		return request{}, ErrOutcome
	}
	r := request{mode: wantNew, generation: generation(x.plan.Before.Generation)}
	if x.plan.Requested != "" {
		r.id = sessionID(x.plan.Requested)
		if recoveryApproved || o.held[r.id] != x {
			return request{}, ErrState
		}
		err := o.decide(x.pin, func(d *peerstate.Decision) error {
			if err := x.live(); err != nil {
				return err
			}
			mode, err := d.Request(x.plan.Prior)
			r.mode = requestMode(mode)
			return x.checkPrior(d, err)
		})
		if err != nil {
			return request{}, err
		}
	} else if recoveryApproved {
		r.mode = wantRecovery
	}
	x.plan.Mode = peerstate.Mode(r.mode)
	return r, nil
}

func (x *setup) respond(
	v *verified, result peerstate.Resolution,
) (decision, error) {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if x.side != listener || !x.resolved || v.pair != x.start || v.pin != x.pin {
		return decision{}, ErrState
	}
	d := decision{generation: generation(x.plan.Before.Generation)}
	req := v.h.req
	var match sharedDisposition
	if x.paired != nil && result == peerstate.Agreement &&
		x.plan.Before == x.paired.before {
		match = x.correlate(req)
	}
	switch {
	case req.mode == wantRecovery:
		if result == peerstate.Disagreement && x.plan.ApprovedRecovery {
			d.outcome = recovery
		} else {
			d.outcome, d.reason = stop, recoveryDeclined
		}
	case result == peerstate.Disagreement:
		d.outcome, d.reason = stop, pairingMismatch
	case result == peerstate.Restricted:
		d.outcome, d.reason = stop, policyRefusal
	case x.explicit != nil && x.explicit.mode != req.mode:
		d.outcome, d.reason = stop, policyRefusal
	case x.selectedDirect && peerstate.ID(req.id) != x.plan.Requested:
		d.outcome, d.reason = stop, policyRefusal
	case x.start.firstOnly && (req.mode != wantNew || req.id != "" ||
		result != peerstate.Agreement || d.generation != (generation{}) ||
		req.generation != (generation{})):
		d.outcome, d.reason = stop, policyRefusal
	case x.paired != nil && (match == sharedNoWait || match == sharedDuplicate):
		owned, err := x.contention(req.id)
		if err != nil {
			return decision{}, err
		}
		if owned {
			d.outcome = busy
		} else {
			d.outcome, d.reason = stop, continuationUnavailable
		}
	case x.paired != nil && match != sharedMatched &&
		(match != sharedUnrelatedNew || !x.paired.permitsNew()):
		d.outcome, d.reason = stop, policyRefusal
	case req.mode == wantNew:
		d.outcome = newSession
	default:
		if err := x.live(); err != nil {
			return decision{}, err
		}
		reply, err := x.respondPrior(req)
		switch {
		case err == nil:
			d.outcome = reply
			o.held[req.id] = x
		case errors.Is(err, peerstate.ErrBusy):
			d.outcome = busy
		case errors.Is(err, ErrOwnerUnavailable):
			return decision{}, err
		default:
			d.outcome, d.reason = stop, continuationUnavailable
		}
	}
	x.plan.Result = peerstate.Outcome(d.outcome)
	return d, nil
}
