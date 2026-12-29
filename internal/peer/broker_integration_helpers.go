//go:build kamune_v3_integration

package peer

import (
	"sync/atomic"
	"time"
)

// A fixed transport test only. Do not expose the untrusted stream.
func (s BrokerStream) Probe(write bool, deadline time.Time) error {
	if s.stream == nil || s.spent == nil || s.spent.Load() ||
		s.stream.path.match == nil || s.stream.path.match.origin.owner != nil ||
		deadline.IsZero() {
		return ErrAssociation
	}
	w := s.stream.wire
	if err := w.SetDeadline(deadline); err != nil {
		return err
	}
	if write {
		_, err := w.writeFrame([]byte{1})
		return err
	}
	frame, err := w.readFrame(func(n int) bool { return n == 1 })
	if err != nil {
		return err
	}
	if len(frame) != 1 || frame[0] != 1 {
		return ErrFrame
	}
	return nil
}

func (l BrokerListener) Accept() (BrokerStream, error) {
	if l.listener == nil {
		return BrokerStream{}, ErrAssociation
	}
	d := l.dispatch
	d.mu.Lock()
	if d.done != nil || d.managed {
		d.mu.Unlock()
		return BrokerStream{}, ErrAssociation
	}
	d.manual = true
	d.mu.Unlock()
	s, err := acceptBrokerKCP(l.listener)
	if err != nil {
		return BrokerStream{}, err
	}
	return BrokerStream{stream: &s, spent: new(atomic.Bool)}, nil
}
