package peerstate

// Replacement is a volatile witness for one A-to-B decision. It is
// never serialized. The owner keeps one copy of this handle only while
// the original reservation or its first attachment is live. Copies
// share their lifetime. All calls are under that owner's lock.
type Replacement struct{ private *replacement }

type replacement struct {
	run      *epoch
	first    Handle
	revision PairRevision
	prior    Session
	side     Role
	mode     Mode
	finished bool
}

// Replace stages a terminal change to the prior ownership record. Both
// IDs and capacity for the destination must already be reserved. Retire
// the old pool in this transaction. Commit before the listener sends
// success, or atomically with the dialer's new attachment. Never roll
// back a committed mark when the reservation is released.
func (s *Session) Replace(
	a Access, side Role, mode Mode, next ID, now Stamp,
) (Replacement, error) {
	if !next.Valid() || next == s.ID {
		return Replacement{}, ErrSession
	}
	if err := s.Recheck(a, side, mode, NewSession, now); err != nil {
		return Replacement{}, err
	}
	s.ReplacedBy = next
	return Replacement{&replacement{
		prior: *s, side: side, mode: mode, run: now.run,
	}}, nil
}

// Attach does not create an accepted session from an old ID or a
// recorded destination alone. Only the original reservation can reach
// this stage after a fully written or authenticated successful Confirm.
func (w Replacement) Attach(
	old Session, a Access, now Stamp,
) (Session, Handle, error) {
	p := w.private
	if p == nil || p.finished || p.first != (Handle{}) {
		return Session{}, Handle{}, ErrReplaced
	}
	p.finished = true
	if p.run != now.run || p.prior != old {
		return Session{}, Handle{}, ErrReplaced
	}
	// Recheck the original constraints without removing the committed
	// mark. The owner must also recheck both reservations at publication.
	next := old.ReplacedBy
	old.ReplacedBy = ""
	if err := old.Recheck(a, p.side, p.mode, NewSession, now); err != nil {
		return Session{}, Handle{}, err
	}
	binding := old.Binding
	binding.ID = next
	current, h, err := New(binding, p.side, old.DenyFallback, now)
	if err != nil {
		return Session{}, Handle{}, err
	}
	p.first = h
	p.finished = false
	return current, h, nil
}

// Retry returns no session and follows no replacement chain. Only the
// original pending reservation or its first live destination is busy.
// Detachment, failure, restart and even a later continuation of B all
// leave A permanently unavailable.
func (w Replacement) Retry(
	old Session, a Access, current *Session, now Stamp,
) error {
	if !old.matches(a) || old.ReplacedBy == "" {
		return ErrEligibility
	}
	p := w.private
	if p == nil || p.finished || p.prior != old || p.run != now.run {
		return ErrReplaced
	}
	if p.first == (Handle{}) {
		if current == nil {
			return ErrBusy
		}
	} else if current != nil && current.Owns(p.first) {
		return ErrBusy
	}
	p.finished = true
	return ErrReplaced
}

// Release on any failure, loss of the exact first owner, or shutdown.
func (w Replacement) Release() {
	if w.private != nil {
		w.private.finished = true
	}
}
