package peerstate

import "math"

// Provisional per-pair bound, independent of session capacity. A full
// orphan set requires explicit revocation even on a fresh connection.
const CheckLimit = 16

// Only the owner of this precise attempt may resolve its marker.
// Never encode a Check, a Clearance or their live witnesses.
type Check struct{ lease *checkLease }
type Clearance struct{ lease *checkLease }

type checkLease struct {
	before  PairRevision
	orphans [CheckLimit]uint64
	attempt uint64
}

type Resolution byte

const (
	Agreement Resolution = iota + 1
	Disagreement
	Restricted
	AwaitAttachment
)

// Capture the set, independent of marker positions and concurrent
// successful checks. Approval cannot be reused for later uncertainty.
func (r *Relationship) orphans() [CheckLimit]uint64 {
	var out [CheckLimit]uint64
	count := 0
	for i, n := range r.Markers {
		if n != 0 && r.live[i] == nil {
			out[count] = n
			count++
		}
	}
	return out
}

func (r *Relationship) Blocked() bool {
	return r.Suspended || r.orphans()[0] != 0
}

// Arm before the dialer sends flight three or the verified listener
// compares it. Do not release the witness to a caller before commit.
func (r *Relationship) Arm(before PairRevision) (Check, error) {
	if r.PairRevision != before {
		return Check{}, ErrStale
	}
	if err := r.Validate(); err != nil {
		return Check{}, err
	}
	if r.Generation == (Generation{}) {
		return Check{}, ErrPair
	}
	if r.Attempts == math.MaxUint64 || r.Authority == math.MaxUint64 {
		return Check{}, ErrRevision
	}
	for i, n := range r.Markers {
		if n != 0 {
			continue
		}
		w := &checkLease{
			before: before, attempt: r.Attempts + 1, orphans: r.orphans(),
		}
		r.Attempts = w.attempt
		r.Markers[i], r.live[i] = w.attempt, w
		return Check{w}, nil
	}
	return Check{}, ErrCheckLimit
}

func (r *Relationship) index(w *checkLease) (int, error) {
	if err := r.Validate(); err != nil {
		return 0, err
	}
	if w != nil && r.samePair(w.before) {
		for i, candidate := range r.live {
			if candidate == w {
				return i, nil
			}
		}
	}
	return 0, ErrStale
}

func (r *Relationship) current(w *checkLease) bool {
	return w.before == r.PairRevision && w.orphans == r.orphans()
}

func (r *Relationship) remove(i int) {
	copy(r.live[i:], r.live[i+1:])
	copy(r.awaiting[i:], r.awaiting[i+1:])
	copy(r.Markers[i:], r.Markers[i+1:])
	const last = CheckLimit - 1
	r.live[last], r.awaiting[last], r.Markers[last] = nil, false, 0
}

// Cancel is for timeout, generic rejection, stale work or failure
// without a verified current difference. Once disagreement is known,
// its resolution takes priority even if the context was cancelled.
func (r *Relationship) Cancel(c Check) error {
	i, err := r.index(c.lease)
	if err != nil {
		return err
	}
	r.remove(i)
	return nil
}

// Lose retires a witness in committed memory when resolution fails.
// Never run delayed cleanup against that orphan. An uncertain commit
// additionally requires fencing the whole owner until validated reopen.
func (r *Relationship) Lose(c Check) error {
	i, err := r.index(c.lease)
	if err != nil {
		return err
	}
	r.live[i], r.awaiting[i] = nil, false
	return nil
}

// Restart forgets all witnesses without modifying any durable marker.
func (r *Relationship) Restart() {
	clear(r.live[:])
	clear(r.awaiting[:])
}

// Compare handles a verified current flight, including Busy or Stop.
// approvedNew is only for a locally approved fresh New over direct TCP
// or a fresh invitation. Keep that marker until attachment or failure.
// An unpaired endpoint never arms a check and stays unpaired.
func (r *Relationship) Compare(
	c Check, remote Generation, approvedNew bool,
) (Resolution, Clearance, error) {
	w := c.lease
	i, err := r.index(w)
	if err != nil {
		return 0, Clearance{}, err
	}
	if !r.current(w) || r.awaiting[i] {
		return 0, Clearance{}, ErrStale
	}
	if r.Generation != remote {
		// Arm reserves space for this increment. Other comparisons
		// become stale, but retain their own markers until cleanup.
		r.remove(i)
		r.Suspended = true
		r.Authority++
		return Disagreement, Clearance{}, nil
	}
	if !r.Blocked() {
		r.remove(i)
		return Agreement, Clearance{}, nil
	}
	if !approvedNew {
		r.remove(i)
		return Restricted, Clearance{}, nil
	}
	r.awaiting[i] = true
	return AwaitAttachment, Clearance{w}, nil
}

// Clear only in the successful local attachment transaction. On
// refusal or failed attachment the owner cancels just its own check.
// Clearing another live check or a newly orphaned one is forbidden.
func (r *Relationship) Clear(c Clearance) error {
	w := c.lease
	i, err := r.index(w)
	if err != nil {
		return err
	}
	if !r.current(w) || !r.awaiting[i] || !r.Blocked() {
		return ErrClearance
	}
	for _, other := range r.live {
		if other != nil && other != w {
			return ErrClearance
		}
	}
	r.Restart()
	clear(r.Markers[:])
	r.Suspended = false
	r.Authority++
	return nil
}
