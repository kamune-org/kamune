package peerstate

import (
	"errors"
	"sync"
)

var ErrLoan = errors.New("invalid peer routing root loan")

// Lend derives R from the selected live connection only when requested
// by this decision. It must stage it once, synchronously, then clear it.
type Lend func(stage func([]byte) error) error

type loan struct {
	mu                     sync.Mutex
	root                   Root
	called, failed, closed bool
}

func (l *loan) stage(raw []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.called {
		l.failed = true
		return ErrLoan
	}
	l.called = true
	root, err := ParseRoot(raw)
	if err != nil {
		l.failed = true
		return ErrLoan
	}
	l.root = root
	clear(root[:])
	return nil
}

func (s *Entry) installPool(lend Lend) error {
	if lend == nil {
		return ErrLoan
	}
	l := new(loan)
	err := lend(l.stage)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	defer clear(l.root[:])
	if err != nil {
		return err
	}
	if !l.called || l.failed {
		return ErrLoan
	}
	s.Pool = l.root
	return nil
}

// Confirmation is available only to the current mutually confirmed
// attempt. The coordinator checks handshake start order, credentials,
// path, intent and consent under the same lock. Retired is sampled
// from the selected connection's retirement gate under that lock.
type Confirmation struct {
	Secret       []byte
	Selected     Handle
	Before       PairRevision
	Remote, Next Generation
	Retired      bool
}

// Confirm stages the complete pair and any eligible initial pool.
// Recheck the exact original attachment even for a pair-only save.
// Never ask for an exporter after ownership loss or absolute expiry.
func (d *Decision) Confirm(p Confirmation, lend Lend) (bool, error) {
	l := d.ledger
	r, err := l.relationship(p.Before)
	if err != nil {
		return false, err
	}
	s := l.Sessions[p.Selected.id]
	if s == nil || s.Pair() != p.Before.PairID ||
		!s.sameAttachment(p.Selected) || s.Invalidated ||
		s.Generation != (Generation{}) {
		return false, ErrOwner
	}
	if err := l.CheckGeneration(r.PairID, p.Next, p.Remote); err != nil {
		return false, err
	}
	old := r.Generation
	if err := r.Install(p.Before, p.Remote, p.Next, p.Secret); err != nil {
		return false, err
	}
	if old != (Generation{}) {
		for _, other := range l.Sessions {
			if other.Pair() == r.PairID && other.Generation == old {
				other.Invalidated = true
				other.Pool = Root{}
			}
		}
	}
	if p.Retired {
		return false, nil
	}
	associate, err := s.Associate(p.Selected, p.Next, d.now)
	if err != nil || !associate {
		return false, err
	}
	if err := s.installPool(lend); err != nil {
		return false, err
	}
	return true, nil
}
