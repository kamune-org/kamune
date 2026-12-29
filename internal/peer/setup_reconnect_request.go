package peer

import (
	"errors"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// Call under book.mu only after verifier approval and generation
// agreement. A late or unrelated request must not acquire an ID merely
// because this owner has a matching session in the ledger.
func (x *setup) correlate(req request) sharedDisposition {
	p := x.paired.reconnect
	if p == nil {
		if req.mode == wantNew && req.id == "" {
			return sharedUnrelatedNew
		}
		if d := x.paired.direct; d != nil && d.driver == x &&
			x.side == listener && x.slot != nil && req.id.valid() {
			return sharedMatched
		}
		return sharedInvalid
	}
	if x.slot == nil {
		return sharedInvalid
	}
	if l := p.shared; l != nil {
		if x.slot.shared != l.route || x.owner != l.owner {
			return sharedInvalid
		}
		w, m := l.route.table.bind(l.route, x.slot.provisional, req)
		if m != sharedMatched {
			return m
		}
		if w.search == nil || w.search.wait != w ||
			w.search.selection != l.choice {
			return sharedInvalid
		}
		p.search, p.window = w.search, w
		p.bound <- w
	}
	if p.search == nil || req.id == "" ||
		peerstate.ID(req.id) != p.search.loss.prior.Requested {
		return sharedInvalid
	}
	deny := x.plan.DenyFallback
	x.plan.Prior = p.search.loss.prior
	x.plan.DenyFallback = deny || x.plan.DenyFallback
	if !x.paired.permitsPrior(x) {
		return sharedInvalid
	}
	return sharedMatched
}

// A verified duplicate may need encrypted Busy after the wait is
// gone. Consult the current ownership evidence for a refusal only.
// Never call Respond, reserve, or follow A to its replacement here.
func (x *setup) contention(id sessionID) (bool, error) {
	o := x.owner
	err := o.edit(x.pin, func(l *peerstate.Ledger) error {
		if err := x.live(); err != nil {
			return err
		}
		s := l.Sessions[peerstate.ID(id)]
		if s == nil || s.Remote != x.pin.Identity {
			return nil
		}
		p := peerstate.Prior{
			Requested: s.ID, Before: x.plan.Before, Owner: s.Owner,
			DenyFallback: x.plan.DenyFallback,
		}
		return l.Decide(o.clock, o.now, func(d *peerstate.Decision) error {
			err := d.Ownership(p)
			if errors.Is(err, peerstate.ErrReplaced) {
				return d.Retry(p, o.replaced[id])
			}
			if err == nil && o.held[id] != nil {
				return peerstate.ErrBusy
			}
			return err
		})
	})
	if errors.Is(err, ErrOwnerUnavailable) {
		return false, err
	}
	return errors.Is(err, peerstate.ErrBusy), nil
}

// The matching attempt may have an older snapshot than the currently
// attached owner. Only its original witness may reach Respond.
func (x *setup) respondPrior(req request) (outcome, error) {
	if !x.selectedDirect && (x.paired == nil || x.paired.direct != nil) {
		if err := x.prior(req.id); err != nil {
			return 0, err
		}
	}
	if x.paired != nil && !x.paired.permitsPrior(x) {
		return 0, peerstate.ErrOwner
	}
	var reply peerstate.Outcome
	o := x.owner
	err := o.decide(x.pin, func(tx *peerstate.Decision) error {
		if err := x.live(); err != nil {
			return err
		}
		if held := o.held[req.id]; held != nil && held != x {
			return x.checkPrior(tx, tx.Ownership(x.plan.Prior))
		}
		var err error
		reply, err = tx.Respond(x.plan.Prior, peerstate.Mode(req.mode))
		return x.checkPrior(tx, err)
	})
	if x.paired != nil && errors.Is(err, peerstate.ErrOwner) {
		// A competing attachment moved the owner after discovery.
		// A current Busy can be sent, but it cannot replace our
		// original witness to authorize anything else.
		owned, failure := x.contention(req.id)
		if failure != nil {
			return 0, failure
		}
		if owned {
			return 0, peerstate.ErrBusy
		}
	}
	return outcome(reply), err
}
