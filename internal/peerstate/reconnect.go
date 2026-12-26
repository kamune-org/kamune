package peerstate

// Access is supplied by the current verified owner after its pin, pair,
// reservation and generation checks. Blocked includes suspension and
// uncertainty from an unresolved check. No routing root grants access.
type Access struct {
	Binding
	Blocked      bool
	DenyFallback bool
}

type Availability byte

const (
	Available Availability = iota + 1
	Expired
	Missing
)

func (s *Session) matches(a Access) bool {
	return s.Binding == a.Binding && s.Valid() &&
		s.Generation != (Generation{}) && !s.Invalidated &&
		s.State != Closed && !a.Blocked
}

// Evaluate never refreshes a clock or infers an idle end from startup.
// A retained invalid record is distinct from known data loss. Only
// reliable evidence of absolute expiry can override an unknown end.
func (s *Session) Evaluate(a Access, now Stamp) (Availability, error) {
	if !s.matches(a) {
		return 0, ErrEligibility
	}
	if s.ReplacedBy != "" {
		return 0, ErrReplaced
	}
	if s.State == Active {
		return 0, ErrBusy
	}
	if err := s.Validate(now.wall); err != nil {
		return 0, err
	}
	latest := s.Ended
	if s.State == Unclean {
		latest = s.Checkpoint
		if latest == (Stamp{}) {
			latest = s.Attached
		}
	}
	if !now.validNow() || !now.follows(latest) {
		return 0, ErrTime
	}
	expired, err := now.reached(s.Created, AgeLimit)
	if err != nil {
		return 0, err
	}
	if expired {
		return Expired, nil
	}
	switch s.State {
	case Detached:
		// A validated end is at least as recent as the attachment.
		expired, err = now.reached(s.Ended, IdleLimit)
		if err != nil {
			return 0, err
		}
		if expired {
			return Expired, nil
		}
	case Unclean:
		if s.Checkpoint == (Stamp{}) {
			return 0, ErrUnknownEnd
		}
		stale, err := now.reached(s.Checkpoint, IdleLimit)
		if err != nil {
			return 0, err
		}
		if stale {
			return 0, ErrUnknownEnd
		}
	default:
		return 0, ErrSession
	}
	if s.Missing {
		return Missing, nil
	}
	return Available, nil
}

type Mode byte
type Outcome byte

// Only modes that carry a prior ID belong here.
const (
	ContinueOrNew Mode = 0x03
	ContinueOnly  Mode = 0x04
	Fallback      Mode = 0x05

	NewSession Outcome = 0x01
	Continued  Outcome = 0x02
)

// Request is the dialer's choice before flight 3. Fallback still carries
// the prior ID, and still needs independent approval by the listener.
func (s *Session) Request(a Access, now Stamp) (Mode, error) {
	state, err := s.Evaluate(a, now)
	if err != nil {
		return 0, err
	}
	if s.DenyFallback || a.DenyFallback {
		if state != Available {
			return 0, ErrEligibility
		}
		return ContinueOnly, nil
	}
	if state != Available {
		return Fallback, nil
	}
	return ContinueOrNew, nil
}

// Respond is the listener's decision. A dialer requesting fallback can
// have lost its own session even though the listener is still eligible.
func (s *Session) Respond(a Access, mode Mode, now Stamp) (Outcome, error) {
	state, err := s.Evaluate(a, now)
	if err != nil {
		return 0, err
	}
	if state == Available && (mode == ContinueOnly || mode == ContinueOrNew) {
		return Continued, nil
	}
	if !s.DenyFallback && !a.DenyFallback &&
		(mode == ContinueOrNew || mode == Fallback) {
		return NewSession, nil
	}
	return 0, ErrEligibility
}

// Recheck the exact requested outcome before publication. Never convert
// an accepted continuation to a replacement at local attachment.
func (s *Session) Recheck(
	a Access, side Role, mode Mode, result Outcome, now Stamp,
) error {
	if side == Listener {
		want, err := s.Respond(a, mode, now)
		if err != nil {
			return err
		}
		if want == result {
			return nil
		}
		return ErrEligibility
	}
	if side != Dialer {
		return ErrSession
	}
	state, err := s.Evaluate(a, now)
	if err != nil {
		return err
	}
	switch mode {
	case ContinueOnly, ContinueOrNew:
		if result == Continued && state == Available {
			return nil
		}
		if mode == ContinueOnly {
			return ErrEligibility
		}
	case Fallback:
		if state == Available {
			return ErrEligibility
		}
	default:
		return ErrEligibility
	}
	if result == NewSession && !s.DenyFallback && !a.DenyFallback {
		return nil
	}
	return ErrEligibility
}
