package peer

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// A first chat starts without a pair, recovery or continuation.
func (a attachment) firstChat() bool {
	return a.req.mode == wantNew && a.req.id == "" &&
		a.req.generation == (generation{}) && a.result.outcome == newSession &&
		a.result.generation == (generation{})
}

func (x *setup) matches(a attachment) bool {
	if q := x.explicit; q != nil && (a.req.mode != q.mode || a.req.id != "" ||
		q.mode == wantNew && (a.req.generation == (generation{}) ||
			a.req.generation != a.result.generation)) {
		return false
	}
	if x.start.firstOnly && !a.firstChat() {
		return false
	}
	if p := x.paired; p != nil && (x.plan.Before != p.before ||
		a.req.id == "" && (!p.permitsNew() || a.req.mode != wantNew ||
			a.result.outcome != newSession) ||
		a.req.id != "" && !p.permitsPrior(x) ||
		a.req.generation != generation(p.before.Generation) ||
		a.result.generation != a.req.generation) {
		return false
	}
	gen := a.req.generation
	if a.side == listener {
		gen = a.result.generation
	}
	return a.pin == x.pin && a.side == x.side &&
		a.req.permitsSuccess(a.result) &&
		a.req.id == sessionID(x.plan.Requested) &&
		a.req.mode == requestMode(x.plan.Mode) &&
		a.result.outcome == outcome(x.plan.Result) &&
		gen == generation(x.plan.Before.Generation) &&
		a.remoteGeneration() == x.received
}

// The listener calls this from the pre-send callback. The dialer calls
// only after authenticating Confirm and resolving generation evidence.
// A fresh ID comes from the final transcript, never from a caller.
func (x *setup) reserve(v *verified, id sessionID) error {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if !x.resolved || x.reserved || x.start != v.pair || x.pin != v.pin {
		return ErrState
	}
	if err := x.live(); err != nil {
		return err
	}
	h := v.h
	actual, err := h.tentativeID()
	if err != nil || actual != id {
		return ErrOutcome
	}
	if x.side == dialer {
		x.plan.Result = peerstate.Outcome(h.result.outcome)
	}
	if !x.matches(attachment{
		side: h.side, pin: v.pin, req: h.req, result: h.result,
	}) {
		return ErrOutcome
	}
	if h.req.id != "" && o.held[h.req.id] != x {
		return peerstate.ErrOwner
	}
	if h.result.outcome != continued {
		if err := x.reserveFresh(id); err != nil {
			return err
		}
	}
	x.plan.ID = peerstate.ID(id)
	if x.side == listener {
		var w peerstate.Replacement
		err := o.decide(x.pin, func(d *peerstate.Decision) error {
			if err := x.live(); err != nil {
				return err
			}
			var err error
			w, err = d.Prepare(x.plan)
			return err
		})
		if err != nil {
			w.Release()
			return err
		}
		if w != (peerstate.Replacement{}) {
			x.plan.Pending = w
			o.replaced[h.req.id] = w
		}
	}
	o.held[id] = x
	x.final = h.digest()
	x.reserved = true
	return nil
}

// Only the serial driver retaining this reservation may attach. After
// commit the record points directly at its retirement owner and keeps
// no setup context, admission slot or pending check.
func (x *setup) attach(
	ctx context.Context, a attachment, life recordLifetime, borrow rootBorrow,
) error {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if !x.reserved || life.record == nil || !x.matches(a) ||
		a.final != x.final || a.id != sessionID(x.plan.ID) ||
		o.held[a.id] != x || a.req.id != "" && o.held[a.req.id] != x {
		return peerstate.ErrOwner
	}
	if err := x.live(); err != nil {
		return err
	}
	var installed peerstate.Attached
	var after peerstate.PairRevision
	err := o.edit(x.pin, func(l *peerstate.Ledger) error {
		err := l.Decide(o.clock, o.now, func(d *peerstate.Decision) error {
			if err := x.live(); err != nil {
				return err
			}
			if err := peerpin.CheckContext(ctx); err != nil {
				return err
			}
			var err error
			installed, err = d.Attach(x.plan, peerstate.Lend(borrow))
			return err
		})
		if err == nil {
			after = revision(l, x.pin.Identity)
		}
		return err
	})
	if err != nil {
		installed.Replacement.Release()
		return err
	}
	if x.plan.Clearance != (peerstate.Clearance{}) {
		_ = o.book.invalidate(x.pin.Identity, nil)
		o.cancelPeer(x.pin.Identity, x)
	}
	if installed.Replacement != (peerstate.Replacement{}) {
		o.replaced[a.req.id] = installed.Replacement
	}
	// No peer or application can use this record before local commit.
	o.chats.Add(1)
	life.record.released = o.chats.Done
	life.record.settled = make(chan struct{})
	delete(o.drops, a.id)
	delete(o.drops, a.req.id)
	life.record.owner = o
	if store, ok := o.port.(interface {
		RecordChat(peerpin.Revision, peerstate.Handle, peerstate.ID,
			bool, time.Time, []byte) error
	}); ok {
		handle := installed.Handle
		life.record.saveChat = func(local bool, sent time.Time, data []byte) error {
			return store.RecordChat(a.pin, handle, peerstate.ID(a.id), local, sent, data)
		}
	}
	link := &localLink{
		record: life.record, intent: a,
		handle: installed.Handle, revision: after,
	}
	o.links[a.id] = link
	if x.paired != nil && x.paired.reconnect != nil {
		p := x.paired.reconnect
		p.committed = true
		if p.shared == nil {
			p.search.clock.end(retryAttached)
			p.search.prepared = nil
		}
	}
	if o.listeners != nil && a.req.id != "" {
		o.listeners.attached(a.req.id, x.slot)
	}
	x.release(true)
	go o.watch(link, life.done)
	return nil
}

func (x *setup) detach(a attachment, why ending, end time.Time) {
	x.owner.detach(a, why, end)
}
