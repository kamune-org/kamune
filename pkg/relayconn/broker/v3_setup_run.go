package broker

import (
	"context"
	"errors"
	"time"
)

// At most one pass over the initial count. Release the setup lock
// every batch. Incoming packets independently check their own entries.
func (s *v3SetupService) sweep() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errV3Stopped
	}
	s.cookies.mu.Lock()
	_, err := s.cookies.advanceLocked()
	s.cookies.mu.Unlock()
	if err != nil {
		s.stop()
		return err
	}
	for remaining := max(1, s.watch.Len()); ; {
		now, err := s.sample()
		if err != nil {
			s.stop()
			return err
		}
		for range min(remaining, s.watch.Len(), v3SweepBatch) {
			head := s.watch.Front()
			s.watch.MoveToBack(head)
			if err = s.inspect(head.Value.(*v3SetupEntry), now); err != nil {
				s.stop()
				return err
			}
		}
		remaining -= v3SweepBatch
		if remaining <= 0 {
			return nil
		}
		s.mu.Unlock()
		s.mu.Lock()
	}
}

// One private service lifetime for the registry and setup timers.
// An independent registry failure also retires outstanding handshakes.
// Closing the service has no authority over client sockets or peer paths.
func (s *v3SetupService) run(ctx context.Context, out chan<- v3Reply) error {
	if out == nil || cap(out) > s.registry.limits.outbound {
		return errV3Limit
	}
	s.mu.Lock()
	if s.closed || s.cancel != nil {
		s.mu.Unlock()
		return errV3Stopped
	}
	run, cancel := context.WithCancel(ctx)
	s.cancel, s.done = cancel, run.Done()
	s.mu.Unlock()
	defer s.close()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	done := make(chan error, 1)
	go func() { done <- s.registry.run(run, out) }()
	for {
		select {
		case err := <-done:
			return err
		case <-ticker.C:
			if err := s.sweep(); err != nil {
				cancel()
				if cause := <-done; !errors.Is(cause, context.Canceled) {
					return errors.Join(err, cause)
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return err
			}
		}
	}
}
