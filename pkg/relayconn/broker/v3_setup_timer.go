package broker

import "time"

// One serialized driver owns a client exchange. It finishes a whole
// write before accepting a datagram or considering another retry.
// Only the test adapter can transfer a verified Ready into records.
type v3SetupTimer struct {
	v3Redacted
	attempt                       v3Attempt
	retryAt                       time.Time
	jitter                        uint8
	gated, writing, paused, ready bool
}

func startSetupV3(
	r v3Reservation, approval v3Approval, jitter uint8,
) (*v3SetupTimer, [][]byte, error) {
	if jitter > 20 {
		return nil, nil, errV3Limit
	}
	a, wire, err := beginV3(r, approval)
	if err != nil {
		return nil, nil, err
	}
	x := &v3SetupTimer{
		attempt: a, jitter: jitter, writing: true, gated: approval.pause,
	}
	return x, wire, nil
}

// The same absolute limit applies to all pieces, including contention
// for the writer. The first Confirm starts the client's channel clocks.
// An authenticated Ready may make these limits shorter.
func (s *v3Setup) cutoff() time.Time {
	end := s.start.Add(s.budget)
	if !s.timeZero.IsZero() {
		seconds := min(s.limits.age, s.limits.idle)
		hard := s.timeZero.Add(time.Duration(seconds) * time.Second)
		if hard.Before(end) {
			end = hard
		}
	}
	return end
}

func (x *v3SetupTimer) deadline() (time.Time, error) {
	s := x.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return time.Time{}, err
	}
	return s.cutoff(), nil
}

// Sample once per interval, after the final piece. Wait longer than
// the service's minimum resend spacing since it starts later, after
// transit and signing. Never move the original Confirm time forward.
func (x *v3SetupTimer) written() error {
	s := x.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if !x.writing {
		return errV3Flight
	}
	x.writing = false
	if s.sends < v3MaxSends {
		// First send waits 500 ms, second one second, plus jitter.
		delay := retryDelayV3(uint8(s.sends), x.jitter)
		x.retryAt = s.last.Add(delay)
	}
	return nil
}

// Poll before every read, including after receiving unrelated traffic
// or an obsolete wakeup. After the final send keep waiting for a reply.
func (x *v3SetupTimer) poll() ([][]byte, time.Time, error) {
	s := x.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return nil, time.Time{}, err
	}
	if x.writing || x.paused || s.expect == v3Complete {
		return nil, time.Time{}, errV3Flight
	}
	next := s.cutoff()
	if !x.retryAt.IsZero() && x.retryAt.Before(next) {
		next = x.retryAt
	}
	if s.last.Before(next) {
		return nil, next, nil
	}
	wire, err := s.send()
	if err != nil {
		return nil, time.Time{}, err
	}
	x.writing, x.retryAt = true, time.Time{}
	return wire, time.Time{}, nil
}

// A malformed envelope and a terminal assembly failure may return
// the same error. Only a surviving attempt can ignore the former.
func (x *v3SetupTimer) accept(
	route v3Route, raw []byte,
) (v3Result, bool, error) {
	if x.writing || x.paused || x.ready {
		return v3Result{}, false, errV3Flight
	}
	out, err := x.attempt.feed(route, raw)
	s := x.attempt.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.expect == 0 {
		return out, false, err
	}
	if s.expect == v3Paused {
		x.paused, x.retryAt = true, time.Time{}
		return v3Result{}, false, nil
	}
	if s.expect == v3Complete {
		x.ready, x.retryAt = true, time.Time{}
		return v3Result{}, true, nil
	}
	if err != nil {
		return v3Result{}, false, nil
	}
	if len(out.wire) > 0 {
		x.writing, x.retryAt = true, time.Time{}
	}
	return out, false, nil
}
