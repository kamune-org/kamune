package peer

import (
	"context"
	"io"
	"time"
)

// Only the complete validated hello ends the first-frame watchdog.
// A shared route can use handoff and revision later. This step does
// not reserve a session or identify a contact.
func (s *slot) admitHello(raw []byte) (*parsedHello, error) {
	first, err := parseHello(raw)
	if err != nil {
		return nil, err
	}
	dropped, err := s.stageHello()
	if err != nil {
		return nil, err
	}
	a := s.pool
	if dropped != nil {
		dropped.close()
	}

	// A canceled encapsulation or signature can still be running.
	// Bound actual work separately from membership of the hello pool.
	select {
	case a.workers <- struct{}{}:
		a.mu.Lock()
		s.worker = true
		err = s.liveLocked(helloStage, time.Now())
		a.mu.Unlock()
		if err != nil {
			return nil, err
		}
	case <-s.ctx.Done():
		return nil, context.Cause(s.ctx)
	}
	return first, nil
}

// A single-ID pool listener transitions the discovery owner at the
// exact admission sample. Acquire the book first. Release both locks
// before closing any victim or waiting for an available worker.
func (s *slot) stageHello() (*slot, error) {
	if p := s.prebound; p != nil {
		book := p.search.owner.book
		book.mu.Lock()
		defer book.mu.Unlock()
	}
	a := s.pool
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if err := s.liveLocked(waiting, now); err != nil {
		return nil, err
	}
	var dropped *slot
	if len(a.hello) >= a.cap.hello {
		dropped = victim(a.hello, s.network)
	}
	if s.shared != nil {
		h, err := s.recordHello(dropped)
		if err != nil {
			return nil, err
		}
		s.provisional, now = h, h.at
	}
	if s.prebound != nil {
		if err := s.prebound.handoff(now); err != nil {
			return nil, err
		}
	}
	if dropped != nil {
		dropped.failLocked(ErrEvicted)
	}
	a.hello = append(a.hello, s)
	s.unqueueLocked()
	s.handoff = now
	s.armLocked(helloStage, now.Add(helloBudget))
	return dropped, nil
}

// Called by authenticate directly after both proofs and Finished. The
// authenticated deadline includes constraints, approval and pin commit.
func (s *slot) admitProof() (time.Time, error) {
	a := s.pool
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if err := s.liveLocked(helloStage, now); err != nil {
		return time.Time{}, err
	}
	if !s.worker {
		return time.Time{}, ErrState
	}
	if a.auth >= a.cap.auth {
		return time.Time{}, ErrAdmission
	}
	if !s.counted && s.source != "" {
		if a.sources[s.source] >= a.cap.source {
			return time.Time{}, ErrAdmission
		}
		a.sources[s.source]++
		s.counted = true
	}
	a.auth++
	s.unqueueLocked()
	s.releaseWorkerLocked()
	s.armLocked(authenticated, now.Add(verifyBudget))
	return s.deadline, nil
}

func (s *slot) approved() error {
	s.pool.mu.Lock()
	defer s.pool.mu.Unlock()
	now := time.Now()
	if err := s.liveLocked(authenticated, now); err != nil {
		return err
	}
	s.armLocked(finishing, now.Add(finishBudget))
	return nil
}

func (s *slot) live(expected stage) error {
	s.pool.mu.Lock()
	defer s.pool.mu.Unlock()
	return s.liveLocked(expected, time.Now())
}

func exactFrame(n int) func(int) bool {
	return func(size int) bool { return size == n }
}

func writeFrame(w carrier, raw []byte) error {
	n, err := w.writeFrame(raw)
	if err == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	return err
}

// accept is driven serially with a preselected local contact. A general
// listener still needs a post-proof contact selection contract. The
// caller always releases the slot, including on failed reads or writes.
func (s *slot) accept() (_ *verified, err error) {
	// The driver may still have blocking cleanup before release.
	defer func() {
		if err != nil {
			s.forgetUnknown()
		}
	}()
	if err := s.live(waiting); err != nil {
		return nil, err
	}
	raw, err := s.wire.readFrame(exactFrame(clientSize))
	if err != nil {
		return nil, err
	}
	first, err := s.admitHello(raw)
	if err != nil {
		return nil, err
	}
	pending, second, proof, err := s.policy.respond(s.ctx, first)
	if err != nil {
		return nil, err
	}
	defer pending.discard()
	pending.slot = s
	for i, frame := range [][]byte{second, proof} {
		if err := s.live(helloStage); err != nil {
			return nil, err
		}
		_, paired := pending.pins.(reconnectPins)
		if i == 1 && (paired || pending.path.broker || s.oneTime ||
			s.prebound != nil || s.shared != nil) {
			err := checkRevision(s.ctx, pending.pins, pending.before, pending.key)
			if err != nil {
				return nil, err
			}
			if err := s.live(helloStage); err != nil {
				return nil, err
			}
		}
		if err := writeFrame(s.wire, frame); err != nil {
			return nil, err
		}
	}
	layout, err := frameLayout(initiatorAuth)
	if err != nil {
		return nil, err
	}
	auth, err := s.wire.readFrame(exactFrame(layout.wireSize()))
	if err != nil {
		return nil, err
	}
	if err := s.live(helloStage); err != nil {
		return nil, err
	}
	return pending.acceptInitiator(auth)
}

// The reserved decision comes from a separate session owner. Keep the
// connection in finishing until that owner commits or the attempt ends.
func (s *slot) reply(
	v *verified, d decision, reserve func(sessionID) error,
) error {
	if v.slot != s {
		return ErrState
	}
	if err := s.live(finishing); err != nil {
		v.h.discard()
		return err
	}
	err := v.reply(d, reserve, func(raw []byte) (int, error) {
		if err := s.live(finishing); err != nil {
			return 0, err
		}
		return s.wire.writeFrame(raw)
	})
	if err != nil {
		return err
	}
	s.pool.mu.Lock()
	defer s.pool.mu.Unlock()
	if err := s.liveLocked(finishing, time.Now()); err != nil {
		v.h.discard()
		return err
	}
	s.confirmed = v.h.req.permitsSuccess(v.h.result)
	return nil
}
