package peerstate

import (
	"errors"

	"github.com/kamune-org/kamune/pkg/attest"
)

// Private measurement limits. Every missing destination of a committed
// fallback also consumes a session slot, even after losing Confirm.
const (
	PeerLimit    = 32
	SessionLimit = 256
)

var (
	ErrLedger   = errors.New("invalid peer ledger")
	ErrCapacity = errors.New("peer ledger full")
)

// An absent routing pool is distinct from loss of session data. A pool
// belongs only to this local owner and can never supply access by itself.
type Entry struct {
	Session
	Pool Root
}

// Ledger contains only peer obligations and confirmed state. Local is
// supplied by the authenticated envelope. Never serialize a handle,
// elapsed time, consent, exporter, pairing attempt or transport key.
type Ledger struct {
	Peers     map[attest.PublicIdentity]*Relationship
	Sessions  map[ID]*Entry
	Local     attest.PublicIdentity
	Floor     int64
	Uncertain bool
}

func NewLedger(local attest.PublicIdentity) *Ledger {
	return &Ledger{
		Local:    local,
		Peers:    make(map[attest.PublicIdentity]*Relationship),
		Sessions: make(map[ID]*Entry),
	}
}

// Clone only a validated ledger. The shared lease pointers are immutable
// witnesses. Everything the transaction can change is staged separately.
func (l *Ledger) Clone() *Ledger {
	next := NewLedger(l.Local)
	next.Floor, next.Uncertain = l.Floor, l.Uncertain
	for id, pair := range l.Peers {
		value := *pair
		next.Peers[id] = &value
	}
	for id, session := range l.Sessions {
		value := *session
		next.Sessions[id] = &value
	}
	return next
}

func (l *Ledger) Discard() {
	if l == nil {
		return
	}
	for _, r := range l.Peers {
		if r != nil {
			*r = Relationship{}
		}
	}
	for _, s := range l.Sessions {
		if s != nil {
			*s = Entry{}
		}
	}
	clear(l.Peers)
	clear(l.Sessions)
	*l = Ledger{}
}

// Validate the stored image before calling Restart. Neither a clean
// transport end nor fresh clock evidence can be inferred on reopen.
func (l *Ledger) Restart() {
	for _, r := range l.Peers {
		r.Restart()
	}
	for _, s := range l.Sessions {
		s.Restart()
	}
}

// CheckGeneration consults only records already held for these peers.
// The owner additionally checks current exchanges and the selected
// attempt under the pairing coordinator's lock.
func (l *Ledger) CheckGeneration(
	p PairID, next, remote Generation,
) error {
	r := l.Peers[p.Remote]
	if p.Local != l.Local || !p.Valid() {
		return ErrPair
	}
	if r != nil {
		if r.PairID != p {
			return ErrPair
		}
		if err := r.Fresh(next, remote); err != nil {
			return err
		}
	} else if next == (Generation{}) || next == remote {
		return ErrGeneration
	}
	for _, s := range l.Sessions {
		if s.Pair() == p && s.Generation == next {
			return ErrGeneration
		}
	}
	return nil
}

// Occupied includes a lost fallback destination even if no local
// session was ever attached there. The owner reserves additional
// uncommitted IDs separately under the same lock.
func (l *Ledger) Occupied() map[ID]struct{} {
	used := make(map[ID]struct{}, len(l.Sessions))
	for id, s := range l.Sessions {
		used[id] = struct{}{}
		if s.ReplacedBy != "" {
			used[s.ReplacedBy] = struct{}{}
		}
	}
	return used
}

func (l *Ledger) Validate() error {
	if l == nil || l.Peers == nil || l.Sessions == nil ||
		l.Local == (attest.PublicIdentity{}) || l.Floor < 0 {
		return ErrLedger
	}
	if len(l.Peers) > PeerLimit || len(l.Sessions) > SessionLimit {
		return ErrCapacity
	}
	for id, r := range l.Peers {
		if r == nil || r.Local != l.Local || r.Remote != id {
			return ErrLedger
		}
		if err := r.Validate(); err != nil {
			return err
		}
	}
	for id, s := range l.Sessions {
		if s == nil || s.ID != id || s.Local != l.Local {
			return ErrLedger
		}
		if err := s.Validate(l.Floor); err != nil {
			return err
		}
		r := l.Peers[s.Remote]
		if r == nil || r.PairID != s.Pair() {
			return ErrLedger
		}
		if s.Generation != (Generation{}) &&
			(s.Generation == r.Generation) == s.Invalidated {
			return ErrLedger
		}
		if s.Pool != (Root{}) && (s.Generation == (Generation{}) ||
			s.Invalidated || s.State == Closed || s.Missing ||
			s.ReplacedBy != "") {
			return ErrLedger
		}
	}
	return l.validateReplacements()
}

func (l *Ledger) validateReplacements() error {
	destinations := make(map[ID]bool)
	count := len(l.Sessions)
	for _, s := range l.Sessions {
		next := s.ReplacedBy
		if next == "" {
			continue
		}
		if destinations[next] || s.DenyFallback {
			return ErrLedger
		}
		destinations[next] = true
		b := l.Sessions[next]
		if b == nil {
			count++
			continue
		}
		if b.Pair() != s.Pair() || b.Generation != s.Generation ||
			!b.Created.follows(s.lastEvent()) {
			return ErrLedger
		}
	}
	if count > SessionLimit {
		return ErrCapacity
	}
	// Each node has at most one predecessor and one successor. Walk
	// once from each head. Every unvisited record belongs to a cycle.
	remaining := len(l.Sessions)
	for id, s := range l.Sessions {
		if destinations[id] {
			continue
		}
		for ; s != nil; s = l.Sessions[s.ReplacedBy] {
			remaining--
		}
	}
	if remaining != 0 {
		return ErrLedger
	}
	return nil
}

func (s *Session) lastEvent() Stamp {
	if s.Ended != (Stamp{}) {
		return s.Ended
	}
	if s.Checkpoint != (Stamp{}) {
		return s.Checkpoint
	}
	return s.Attached
}

// Forget removes all rights tied to a superseded pin, including
// replacement decisions. Only a transaction replacing the pin may
// use this. Ordinary revocation retains the pin and its revision.
func (l *Ledger) Forget(before PairRevision) error {
	if before.Local != l.Local || !before.Valid() {
		return ErrStale
	}
	if r := l.Peers[before.Remote]; r != nil {
		if r.PairRevision != before {
			return ErrStale
		}
		*r = Relationship{}
		delete(l.Peers, before.Remote)
	} else if before.Number != 0 {
		return ErrStale
	}
	for id, entry := range l.Sessions {
		if entry.Remote == before.Remote {
			*entry = Entry{}
			delete(l.Sessions, id)
		}
	}
	return nil
}
