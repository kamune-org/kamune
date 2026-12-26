package peerstate

import (
	"errors"
	"time"
)

// Decision is valid only inside one serialized storage update. Sample
// time after acquiring the owner and validating the source image.
// A successful decision remains conditional on durable publication.
type Decision struct {
	ledger *Ledger
	now    Stamp
}

// Decide separates clock evidence from the operation. On refusal the
// caller must still commit maintenance and report the refusal separately.
// Never publish an operation's outputs if the outer transaction fails.
func (l *Ledger) Decide(
	c *Clock, read func() time.Time, apply func(*Decision) error,
) error {
	now, err := l.observe(c, read)
	if err != nil || apply == nil {
		return err
	}
	staged := l.Clone()
	d := &Decision{ledger: staged, now: now}
	defer func() { *d = Decision{} }()
	err = apply(d)
	if err == nil {
		err = staged.Validate()
	}
	if err != nil {
		staged.Discard()
		if errors.Is(err, ErrTime) {
			l.Uncertain = true
		}
		return err
	}
	l.Discard()
	*l = *staged
	return nil
}

// No operation, including an unrelated successful request, can undo
// a rollback or an indeterminate time comparison on this owner.
func (l *Ledger) observe(c *Clock, read func() time.Time) (Stamp, error) {
	if l.Uncertain || c == nil || read == nil {
		l.Uncertain = true
		return Stamp{}, ErrTime
	}
	now, err := c.Observe(read())
	if err != nil || now.wall < l.Floor {
		l.Uncertain = true
		return Stamp{}, ErrTime
	}
	l.Floor = now.wall
	for _, s := range l.Sessions {
		if err := s.retireExpired(now); err != nil {
			l.Uncertain = true
			return Stamp{}, err
		}
	}
	return now, nil
}

// A blocked relationship may still have expired pools. Evaluate time
// separately from suspension, without granting use of the credentials.
// An unknown end blocks use but is not proof of idle expiry.
func (s *Entry) retireExpired(now Stamp) error {
	if s.Pool == (Root{}) {
		return nil
	}
	if s.State == Active {
		expired, err := now.reached(s.Created, AgeLimit)
		if err != nil {
			return err
		}
		if expired {
			s.Pool = Root{}
		}
		return nil
	}
	status, err := s.Evaluate(Access{Binding: s.Binding}, now)
	if errors.Is(err, ErrUnknownEnd) {
		return nil
	}
	if err != nil {
		return err
	}
	if status == Expired {
		s.Pool = Root{}
	}
	return nil
}

// Refresh and End depend on the live owner, even if this attachment
// lost all paired rights. The caller also checks the retirement gate.
// Callbacks from a previous owner cannot even advance the time floor.
func (l *Ledger) Refresh(c *Clock, read func() time.Time, h Handle) error {
	s := l.Sessions[h.id]
	if s == nil || !s.Owns(h) {
		return ErrOwner
	}
	now, err := l.observe(c, read)
	if err != nil {
		return err
	}
	if err := s.Refresh(h, now); err != nil {
		l.Uncertain = true
		return err
	}
	return nil
}

// End must be committed even when time is indeterminate. Keep the
// original retirement instant separate from the later cleanup sample.
func (l *Ledger) End(
	c *Clock, read func() time.Time, h Handle, at time.Time, closed bool,
) error {
	s := l.Sessions[h.id]
	if s == nil || !s.Owns(h) {
		return ErrOwner
	}
	now, err := l.observe(c, read)
	var end Stamp
	if err == nil {
		end, err = c.Event(at)
	}
	if detach := s.Detach(h, end, closed); err == nil {
		err = detach
	}
	if closed {
		s.Pool = Root{}
	}
	if err == nil {
		err = s.retireExpired(now)
	}
	if err != nil {
		l.Uncertain = true
	}
	return err
}

// Revoke does not depend on clock health or session capacity. The
// owner must invalidate all live transports and pending work for these
// identities at local commit, then release transports outside its lock.
func (l *Ledger) Revoke(before PairRevision) error {
	r, err := l.relationship(before)
	if err != nil {
		return err
	}
	if err := r.Revoke(before); err != nil {
		return err
	}
	l.Peers[before.Remote] = r
	for _, s := range l.Sessions {
		if s.Pair() != before.PairID {
			continue
		}
		s.Pool = Root{}
		s.State = Closed
		s.Invalidated = true
		s.lease = nil
	}
	return nil
}

// An absent relationship represents only a verified pin without pair
// state. Never infer it from missing session or unreadable storage.
func (l *Ledger) relationship(before PairRevision) (*Relationship, error) {
	if before.Local != l.Local || !before.Valid() {
		return nil, ErrPair
	}
	r := l.Peers[before.Remote]
	if r == nil {
		if len(l.Peers) >= PeerLimit {
			return nil, ErrCapacity
		}
		r = &Relationship{PairRevision: PairRevision{PairID: before.PairID}}
	}
	if before != r.PairRevision {
		return nil, ErrStale
	}
	return r, nil
}
