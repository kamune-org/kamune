package peerstate

import "math"

// Prior is local evidence obtained under an exact reservation. Never
// synthesize an ownership record from the peer's requested ID.
type Prior struct {
	Requested    ID
	Before       PairRevision
	Owner        uint64
	DenyFallback bool
}

func (d *Decision) prior(p Prior) (*Entry, Access, error) {
	r, err := d.ledger.relationship(p.Before)
	if err != nil {
		return nil, Access{}, err
	}
	if !r.Automatic(p.Before) {
		return nil, Access{}, ErrEligibility
	}
	s := d.ledger.Sessions[p.Requested]
	if s == nil || s.Owner != p.Owner || s.Pair() != r.PairID ||
		s.Generation != r.Generation {
		return nil, Access{}, ErrOwner
	}
	return s, Access{Binding: s.Binding, DenyFallback: p.DenyFallback}, nil
}

// Ownership checks the retained evidence for a contention decision.
// A pending holder has priority over another request's fallback policy,
// even if the data is missing. This check never authorizes attachment.
func (d *Decision) Ownership(p Prior) error {
	s, x, err := d.prior(p)
	if err != nil {
		return err
	}
	_, err = s.Evaluate(x, d.now)
	return err
}

func (d *Decision) Request(p Prior) (Mode, error) {
	s, x, err := d.prior(p)
	if err != nil {
		return 0, err
	}
	return s.Request(x, d.now)
}

func (d *Decision) Respond(p Prior, mode Mode) (Outcome, error) {
	s, x, err := d.prior(p)
	if err != nil {
		return 0, err
	}
	return s.Respond(x, mode, d.now)
}

// Retry applies only to an already replaced ID. Never expose B via A.
func (d *Decision) Retry(p Prior, w Replacement) error {
	s, x, err := d.prior(p)
	if err != nil {
		return err
	}
	if w.private == nil || w.private.revision != p.Before {
		return ErrReplaced
	}
	var dest *Session
	if b := d.ledger.Sessions[s.ReplacedBy]; b != nil {
		dest = &b.Session
	}
	return w.Retry(s.Session, x, dest, d.now)
}

// Attachment is constructed from a verified request and final outcome.
// Before.Generation must equal the local authenticated field. Received
// is the opposite field. Only a separately approved restricted Recovery
// may use different values. The caller checks path and start order.
type Attachment struct {
	Pending   Replacement
	Clearance Clearance
	ID        ID
	Prior
	Received         Generation
	Role             Role
	Mode             Mode
	Result           Outcome
	ApprovedRecovery bool
}

type Attached struct {
	Replacement Replacement
	Handle      Handle
}

func (l *Ledger) available(id ID) error {
	if !id.Valid() {
		return ErrSession
	}
	used := l.Occupied()
	if _, ok := used[id]; ok {
		return ErrBusy
	}
	if len(used) >= SessionLimit {
		return ErrCapacity
	}
	return nil
}

// ReserveFallback persists A -> B and retires A's pool before the
// listener writes success. B stays unmaterialized. The caller must
// hold both reservations, checking them again at attachment.
func (d *Decision) ReserveFallback(a Attachment) (Replacement, error) {
	if a.Role != Listener || a.Result != NewSession ||
		a.Received != a.Before.Generation || a.Pending.private != nil ||
		a.Clearance.lease != nil || a.ApprovedRecovery {
		return Replacement{}, ErrEligibility
	}
	s, x, err := d.prior(a.Prior)
	if err != nil {
		return Replacement{}, err
	}
	if err := d.ledger.available(a.ID); err != nil {
		return Replacement{}, err
	}
	return d.replace(s, x, a)
}

func (d *Decision) replace(
	s *Entry, x Access, a Attachment,
) (Replacement, error) {
	w, err := s.Replace(x, a.Role, a.Mode, a.ID, d.now)
	if err != nil {
		return Replacement{}, err
	}
	s.Pool = Root{}
	w.private.revision = a.Before
	return w, nil
}

// Prepare checks the exact successful listener decision before writing
// Confirm. Only fallback publishes state here. Test a clearance on a
// private copy so it cannot lift suspension until attachment.
func (d *Decision) Prepare(a Attachment) (Replacement, error) {
	if a.Role != Listener || !a.ID.Valid() {
		return Replacement{}, ErrSession
	}
	if a.Mode == Fresh || a.Mode == Recovery {
		r, err := d.ledger.relationship(a.Before)
		if err != nil {
			return Replacement{}, err
		}
		private := *r
		defer clear(private.Root[:])
		_, err = d.prepareFresh(a, &private)
		return Replacement{}, err
	}
	if a.Result == NewSession {
		return d.ReserveFallback(a)
	}
	if a.Result != Continued || a.ID != a.Requested ||
		a.Received != a.Before.Generation || a.ApprovedRecovery ||
		a.Clearance.lease != nil || a.Pending.private != nil ||
		a.Owner == math.MaxUint64 {
		return Replacement{}, ErrEligibility
	}
	s, x, err := d.prior(a.Prior)
	if err != nil {
		return Replacement{}, err
	}
	return Replacement{}, s.Recheck(x, Listener, a.Mode, Continued, d.now)
}

// Attach is only for a full Confirm write or a verified successful
// reply. Hold the same reservations through publication. Release the
// replacement witness on any failure, including an outer storage error.
func (d *Decision) Attach(a Attachment, lend Lend) (Attached, error) {
	if !a.ID.Valid() || !a.Role.valid() {
		return Attached{}, ErrSession
	}
	if a.Mode == Fresh || a.Mode == Recovery {
		return d.fresh(a, lend)
	}
	if a.Clearance.lease != nil || a.ApprovedRecovery ||
		a.Received != a.Before.Generation {
		return Attached{}, ErrEligibility
	}
	s, x, err := d.prior(a.Prior)
	if err != nil {
		return Attached{}, err
	}
	switch a.Result {
	case Continued:
		if a.ID != a.Requested || a.Pending.private != nil {
			return Attached{}, ErrEligibility
		}
		if err := s.Recheck(x, a.Role, a.Mode, Continued, d.now); err != nil {
			return Attached{}, err
		}
		h, err := s.Continue(x, a.Role, d.now)
		if err != nil {
			return Attached{}, err
		}
		if err := s.installPool(lend); err != nil {
			return Attached{}, err
		}
		return Attached{Handle: h}, nil
	case NewSession:
		return d.fallback(s, x, a, lend)
	default:
		return Attached{}, ErrEligibility
	}
}

func (d *Decision) fallback(
	s *Entry, x Access, a Attachment, lend Lend,
) (Attached, error) {
	w := a.Pending
	if a.Role == Dialer {
		if w.private != nil {
			return Attached{}, ErrReplaced
		}
		if err := d.ledger.available(a.ID); err != nil {
			return Attached{}, err
		}
		var err error
		w, err = d.replace(s, x, a)
		if err != nil {
			return Attached{}, err
		}
	}
	p := w.private
	if p == nil || p.revision != a.Before || p.side != a.Role ||
		p.mode != a.Mode || s.ReplacedBy != a.ID ||
		d.ledger.Sessions[a.ID] != nil {
		return Attached{}, ErrReplaced
	}
	fresh, h, err := w.Attach(s.Session, x, d.now)
	if err != nil {
		return Attached{}, err
	}
	e := &Entry{Session: fresh}
	if err := e.installPool(lend); err != nil {
		w.Release()
		return Attached{}, err
	}
	d.ledger.Sessions[a.ID] = e
	return Attached{Handle: h, Replacement: w}, nil
}

func (d *Decision) fresh(a Attachment, lend Lend) (Attached, error) {
	l := d.ledger
	r, err := l.relationship(a.Before)
	if err != nil {
		return Attached{}, err
	}
	gen, err := d.prepareFresh(a, r)
	if err != nil {
		return Attached{}, err
	}
	b := Binding{Local: r.Local, Remote: r.Remote, Version: r.Version,
		ID: a.ID, Generation: gen}
	s, h, err := New(b, a.Role, a.DenyFallback, d.now)
	if err != nil {
		return Attached{}, err
	}
	e := &Entry{Session: s}
	if gen != (Generation{}) {
		if err := e.installPool(lend); err != nil {
			return Attached{}, err
		}
	} else if lend != nil {
		return Attached{}, ErrLoan
	}
	l.Peers[r.Remote] = r
	l.Sessions[a.ID] = e
	return Attached{Handle: h}, nil
}

func (d *Decision) prepareFresh(
	a Attachment, r *Relationship,
) (Generation, error) {
	if a.Requested != "" || a.Owner != 0 || a.Pending.private != nil {
		return Generation{}, ErrSession
	}
	if err := d.ledger.available(a.ID); err != nil {
		return Generation{}, err
	}
	gen := r.Generation
	if a.Mode == Recovery {
		if a.Result != RecoverySession || !a.ApprovedRecovery ||
			a.Received == gen || a.Clearance.lease != nil ||
			gen != (Generation{}) && !r.Suspended {
			return Generation{}, ErrEligibility
		}
		return Generation{}, nil
	}
	if a.Result != NewSession || a.ApprovedRecovery || a.Received != gen {
		return Generation{}, ErrEligibility
	}
	if a.Clearance.lease != nil {
		if err := r.Clear(a.Clearance); err != nil {
			return Generation{}, err
		}
	}
	if r.Blocked() {
		return Generation{}, ErrEligibility
	}
	return gen, nil
}
