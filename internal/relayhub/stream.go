package relayhub

import (
	"bytes"
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/relaywire"
)

// All state transitions run under hub.mu. Only the legs, lifetime
// timer and capacity accounting can reach a detached session.
type session struct {
	hub                          *Hub
	listener, dialer             *Leg
	timer                        *time.Timer
	offer                        invitation.Offer
	waitingUntil, replaceAt, end time.Time
	token                        relaywire.Token
	instance, match              [16]byte
}

func (s *session) waiting() bool { return s.token != (relaywire.Token{}) }

func (s *session) detach() {
	delete(s.hub.waiting, s.token)
	s.token = relaywire.Token{}
	s.offer.Retire()
}

func (s *session) close() {
	if s.waiting() {
		s.detach()
	}
	delete(s.hub.live, s)
	delete(s.hub.ids, s.instance)
	delete(s.hub.ids, s.match)
	if s.timer != nil {
		s.timer.Stop()
	}
	s.listener.stop()
	if s.dialer != nil {
		s.dialer.stop()
	}
}

func (s *session) cutoff() time.Time {
	if !s.waiting() {
		return s.end
	}
	t := s.waitingUntil
	if s.dialer != nil && s.replaceAt.After(t) {
		t = s.replaceAt
	}
	if !s.end.IsZero() && s.end.Before(t) {
		return s.end
	}
	return t
}

func (s *session) current(now time.Time) bool {
	if _, ok := s.hub.live[s]; !ok {
		return false
	}
	if s.waiting() && s.instance != ([16]byte{}) {
		accepted, err := s.offer.At(now)
		if err != nil {
			s.close()
			return false
		}
		s.waitingUntil = accepted.Until
	}
	if d := s.cutoff(); !d.IsZero() && !now.Before(d) {
		s.close()
		return false
	}
	return true
}

// A queued callback rechecks the current deadline and owner. It can
// never expire a successor that has the original token.
func (s *session) arm() {
	if s.timer != nil {
		s.timer.Stop()
	}
	if d := s.cutoff(); !d.IsZero() {
		s.timer = time.AfterFunc(time.Until(d), func() {
			s.hub.mu.Lock()
			defer s.hub.mu.Unlock()
			if s.current(time.Now()) {
				s.arm()
			}
		})
	}
}

// Leg owns one bounded FIFO. One reader calls Submit and one writer
// calls Next. Both must close the leg on transport failure.
type Leg struct {
	s     *session
	done  chan struct{}
	queue chan relaywire.Frame
}

func (s *session) newLeg() *Leg {
	return &Leg{s: s, done: make(chan struct{}),
		queue: make(chan relaywire.Frame, s.hub.limits.Queue)}
}

func (l *Leg) Done() <-chan struct{} { return l.done }

func (l *Leg) stop() {
	close(l.done)
	for {
		select {
		case <-l.queue:
		default:
			return
		}
	}
}

func (l *Leg) current() bool {
	s := l.s
	return (s.listener == l || s.dialer == l) && s.current(time.Now())
}

func (l *Leg) Close() {
	s := l.s
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	if !l.current() {
		return
	}
	l.leave()
}

func (l *Leg) leave() {
	s := l.s
	if l == s.dialer && s.waiting() {
		l.stop()
		s.dialer = nil
		s.end = time.Time{}
		s.arm()
		return
	}
	s.close()
}

func (l *Leg) enqueue(f relaywire.Frame) bool {
	select {
	case l.queue <- f:
		return true
	default:
		return false
	}
}

// Next serializes delivery with the ownership check that published
// this frame. It never returns a queued frame from a replaced leg.
func (l *Leg) Next(ctx context.Context) (relaywire.Frame, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.done:
		return nil, ErrClosed
	case f := <-l.queue:
		l.s.hub.mu.Lock()
		defer l.s.hub.mu.Unlock()
		if !l.current() {
			return nil, ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return f, nil
	}
}

// Submit forwards only opaque Messages. A successful first enqueue
// makes the reusable slot available before a writer can see the frame.
func (l *Leg) Submit(f relaywire.Frame) error {
	s := l.s
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	if !l.current() {
		return ErrClosed
	}
	switch v := f.(type) {
	case relaywire.Pong:
		return nil
	case relaywire.Ping:
		if l.enqueue(relaywire.Pong{}) {
			return nil
		}
	case relaywire.Message:
		to := s.listener
		if l == s.listener {
			to = s.dialer
		}
		if len(v.Data) == 0 || len(v.Data) > relaywire.MaxMessage ||
			to == nil || l == s.listener && s.waiting() {
			l.leave()
			return relaywire.ErrFrame
		}
		if to.enqueue(relaywire.Message{Data: bytes.Clone(v.Data)}) {
			if s.waiting() {
				s.detach()
				s.arm()
			}
			return nil
		}
	default:
		l.leave()
		return relaywire.ErrFrame
	}
	s.close()
	return ErrQueue
}
