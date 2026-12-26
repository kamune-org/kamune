package peerstate

import (
	"errors"
	"math"

	"github.com/kamune-org/kamune/pkg/attest"
)

var (
	ErrSession     = errors.New("invalid peer session")
	ErrOwner       = errors.New("peer session owner changed")
	ErrEligibility = errors.New("peer session ineligible")
	ErrUnknownEnd  = errors.New("peer session end time unknown")
	ErrBusy        = errors.New("peer session busy")
	ErrReplaced    = errors.New("peer session replaced")
)

const Version = 0x03

type Generation [32]byte
type ID string

func (id ID) Valid() bool {
	if len(id) != 24 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

type Role byte

const (
	Dialer Role = iota + 1
	Listener
)

func (r Role) valid() bool { return r == Dialer || r == Listener }

type State byte

const (
	Active State = iota + 1
	Detached
	Unclean
	Closed
)

// Binding is retained independently of chat history and routing keys.
// Zero generation is allowed only for conversations without paired rights.
type Binding struct {
	Local, Remote attest.PublicIdentity
	ID            ID
	Generation    Generation
	Version       byte
}

func (b Binding) Valid() bool {
	return b.ID.Valid() && b.Pair().Valid()
}

// Missing describes known absence of session data with intact ownership
// evidence. Neither an unreadable record nor missing chat history counts.
type Session struct {
	lease      *lease
	ReplacedBy ID
	Created    Stamp
	Attached   Stamp
	Checkpoint Stamp
	Ended      Stamp
	Binding
	Owner        uint64
	LastRole     Role
	State        State
	Missing      bool
	DenyFallback bool
	Invalidated  bool
}

func (s *Session) Validate(floor int64) error {
	if !s.Valid() || s.Owner == 0 || !s.LastRole.valid() ||
		s.Owner > 1 && s.Generation == (Generation{}) ||
		s.ReplacedBy != "" && (!s.ReplacedBy.Valid() ||
			s.ReplacedBy == s.ID || s.Generation == (Generation{})) {
		return ErrSession
	}
	if !s.Attached.follows(s.Created) || s.Attached.wall > floor ||
		s.Owner == 1 && s.Created != s.Attached ||
		s.Attached.wall-s.Created.wall >= int64(AgeLimit) {
		return ErrTime
	}
	last := s.Attached
	if s.Checkpoint != (Stamp{}) {
		if !s.Checkpoint.follows(last) || s.Checkpoint.wall > floor {
			return ErrTime
		}
		last = s.Checkpoint
	}
	switch s.State {
	case Active:
		if s.ReplacedBy != "" || s.Missing || s.Ended != (Stamp{}) {
			return ErrSession
		}
	case Unclean:
		if s.Ended != (Stamp{}) {
			return ErrTime
		}
	case Detached, Closed:
		if s.State == Closed && s.Ended == (Stamp{}) {
			break
		}
		if !s.Ended.follows(last) || s.Ended.wall > floor {
			return ErrTime
		}
	default:
		return ErrSession
	}
	return nil
}

// A nonzero-size token also distinguishes separate staged attachments
// with the same ID and counter before either has been published.
type lease struct{ _ byte }

// A handle is scoped to the exact original attachment. Pairing may
// associate a generation later without changing this identity or owner.
type Handle struct {
	lease         *lease
	run           *epoch
	local, remote attest.PublicIdentity
	id            ID
	number        uint64
}

func (s *Session) handle() Handle {
	return Handle{
		lease: s.lease, run: s.Attached.run,
		local: s.Local, remote: s.Remote,
		id: s.ID, number: s.Owner,
	}
}

func (s *Session) Owns(h Handle) bool {
	return s.State == Active && s.sameAttachment(h)
}

// After a drop the original handle can still identify a mutually
// confirmed pairing. Only Owns grants rights over a live session.
func (s *Session) sameAttachment(h Handle) bool {
	return h.run != nil && h.lease != nil && h == s.handle()
}

// Stage a new attachment only after reservation of a fresh, collision-
// checked ID. The outer transaction installs any eligible routing root.
func New(b Binding, role Role, denyFallback bool, now Stamp) (
	Session, Handle, error,
) {
	if !b.Valid() || !role.valid() {
		return Session{}, Handle{}, ErrSession
	}
	if !now.validNow() {
		return Session{}, Handle{}, ErrTime
	}
	s := Session{
		lease:   new(lease),
		Binding: b, LastRole: role, State: Active, Owner: 1,
		Created: now, Attached: now, Checkpoint: now,
		DenyFallback: denyFallback,
	}
	return s, s.handle(), nil
}

func (s *Session) Continue(
	a Access, role Role, now Stamp,
) (Handle, error) {
	status, err := s.Evaluate(a, now)
	if err != nil {
		return Handle{}, err
	}
	if status != Available || !role.valid() || s.Owner == math.MaxUint64 {
		return Handle{}, ErrEligibility
	}
	s.Owner++
	s.lease = new(lease)
	s.LastRole, s.State = role, Active
	s.Attached, s.Checkpoint, s.Ended = now, now, Stamp{}
	return s.handle(), nil
}

// Mark progress only while the same attachment still owns a live
// transport. The owner checks retirement before committing the update.
func (s *Session) Refresh(h Handle, now Stamp) error {
	if !s.Owns(h) {
		return ErrOwner
	}
	if now.run != h.run || !now.validNow() ||
		!now.follows(s.Checkpoint) || !now.follows(s.Attached) {
		return ErrTime
	}
	s.Checkpoint = now
	return nil
}

// Detach must take effect even if the clock fails. In that case the
// owner commits the conservative transition and reports ErrTime.
// A stale callback never changes state, even on explicit closure.
func (s *Session) Detach(h Handle, end Stamp, closeSession bool) error {
	if !s.Owns(h) {
		return ErrOwner
	}
	if closeSession {
		s.State = Closed
	} else {
		s.State = Unclean
	}
	if end.run != h.run || !end.validNow() ||
		!end.follows(s.Attached) || !end.follows(s.Checkpoint) {
		return ErrTime
	}
	s.Ended = end
	if !closeSession {
		s.State = Detached
	}
	return nil
}

// Restart consumes no current time. Preserve a missing or old checkpoint
// and an uncertain end across repeated restarts. No owner survives.
func (s *Session) Restart() {
	s.lease = nil
	s.Created = FromUTC(s.Created.UTC())
	s.Attached = FromUTC(s.Attached.UTC())
	s.Checkpoint = FromUTC(s.Checkpoint.UTC())
	s.Ended = FromUTC(s.Ended.UTC())
	if s.State == Active {
		s.State = Unclean
	}
}

// Associate never updates activity. Expiry and ownership loss after
// mutual confirmation permit pair-only publication by the outer owner.
// A storage or time error must abort that transaction.
func (s *Session) Associate(
	h Handle, gen Generation, now Stamp,
) (bool, error) {
	if gen == (Generation{}) || s.Generation != (Generation{}) ||
		s.Invalidated || !s.Valid() {
		return false, ErrEligibility
	}
	if !now.validNow() {
		return false, ErrTime
	}
	if err := s.Validate(now.wall); err != nil {
		return false, err
	}
	if !s.sameAttachment(h) {
		return false, ErrOwner
	}
	if !s.Owns(h) {
		return false, nil
	}
	if !now.follows(s.Checkpoint) {
		return false, ErrTime
	}
	expired, err := now.reached(s.Created, AgeLimit)
	if err != nil || expired {
		return false, err
	}
	s.Generation = gen
	return true, nil
}
