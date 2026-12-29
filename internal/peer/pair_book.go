package peer

import (
	"context"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// The owner and the book share one lock. Only tests supply an owner.
// Check the exact pin and pair state even after losing the session.
// live means that the original attachment still owns the session.
// Only a restricted, approved recovery can authorize replacement.
type pairStatus struct {
	generation generation
	suspended  bool
	restricted bool
	live       bool
	eligible   bool
}

// Publication is synchronous. Borrow the candidate for this transaction
// only. associate permits installing an initial pool only in this same
// transaction, subject to the owner's final eligibility checks.
type pairPublication struct {
	root       []byte
	attachment attachment
	generation generation
	associate  bool
}

type pairOwner interface {
	status(attachment) (pairStatus, error)
	// Check only generations already available for these identities,
	// including live exchanges, retained ownership and check markers.
	// Never persist proposed generations or a collision history.
	checkGeneration(peerpin.Revision, generation) error
	publish(pairPublication, rootBorrow) error
}

// One book per credential lifetime. The key is the full remote identity,
// never the contact handle, connection, transport or logical session ID.
// Keep last-change values for the lifetime of this bounded pin set.
type pairBook struct {
	owner    pairOwner
	peers    map[attest.PublicIdentity]*pairSlot
	scope    *peerpin.Scope
	key      peercred.Key
	budget   time.Duration
	revision uint64
	mu       sync.Mutex
}

type pairSlot struct {
	listeners chan struct{} // exact lifetime of selected paired listeners
	selected  *pairAttempt
	changed   uint64
}

// Capture before starting the dial or entering listener admission,
// including before any wait for ClientHello. A start can be used once.
type pairStart struct {
	book     *pairBook
	revision uint64
	used     atomic.Bool
	adopted  bool
	// The first chat fixture restricts setup independently of whether
	// the established connection implements the pairing route.
	firstOnly      bool
	allowFirstPair bool
}

func (b *pairBook) start() (*pairStart, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.startLocked()
}

func (b *pairBook) startLocked() (*pairStart, error) {
	if b.owner == nil || b.scope == nil || b.budget <= 0 ||
		!b.key.SameActive(b.key) {
		return nil, ErrPairState
	}
	for _, slot := range b.peers {
		slot.reap()
	}
	if b.revision == math.MaxUint64 {
		return nil, ErrPairStale
	}
	return &pairStart{book: b, revision: b.revision}, nil
}

func (s *pairStart) claim(key peercred.Key, before peerpin.Revision) error {
	if s == nil {
		return nil
	}
	if !s.used.CompareAndSwap(false, true) || s.book == nil ||
		before.Scope != s.book.scope || !s.book.key.SameActive(key) {
		return ErrPairStale
	}
	return nil
}

func (b *pairBook) slot(id attest.PublicIdentity) *pairSlot {
	if b.peers == nil {
		b.peers = make(map[attest.PublicIdentity]*pairSlot)
	}
	if b.peers[id] == nil {
		b.peers[id] = new(pairSlot)
	}
	return b.peers[id]
}

// Invalidation also applies to handshakes that have not yet disclosed
// this peer. No increment ever wraps back into a previous revision.
func (b *pairBook) advance(s *pairSlot) {
	if b.revision != math.MaxUint64 {
		b.revision++
	}
	s.changed = b.revision
}

func (h *handshake) checkedRecovery() bool {
	if h == nil || h.req.mode != wantRecovery {
		return false
	}
	return h.side == listener && h.next == confirm ||
		h.side == dialer && h.next == confirm+1 &&
			h.req.permitsSuccess(h.result)
}

// External transitions such as suspension, clearance and revocation
// supersede the whole attempt, even a mutually confirmed candidate.
// The transaction that records suspension for an approved recovery may
// adopt its own resulting revision, never one from another attempt.
func (b *pairBook) invalidate(
	id attest.PublicIdentity, during *verified,
) error {
	s := b.slot(id)
	s.reap()
	if during != nil {
		start, h := during.pair, during.h
		if start == nil || start.book != b || !start.used.Load() ||
			start.adopted || start.revision < s.changed ||
			during.claimed == nil || during.claimed.Load() ||
			during.pin.Identity != id || during.pin.Scope != b.scope ||
			!during.pin.ValidFor(b.key) || !during.key.SameActive(b.key) ||
			!h.checkedRecovery() {
			return ErrPairStale
		}
	}
	if p := s.selected; p != nil {
		p.end(ErrPairStale)
	} else {
		b.advance(s)
	}
	if during != nil {
		during.pair.revision = s.changed
		during.pair.adopted = true
	}
	return nil
}

// A link never changes attachment. All mutable fields are protected by
// book.mu. Always acquire book.mu before the connection mutex.
type pairLink struct {
	book     *pairBook
	slot     *pairSlot
	conn     records
	request  *pairAttempt
	reply    *pairWrite
	bound    attachment
	revision uint64
	position pairPosition
	spent    bool
}

func (s *pairStart) link(r records) (*pairLink, error) {
	if s == nil {
		return nil, nil
	}
	b := s.book
	if b == nil || !s.used.Load() || r.attached.pin.Scope != b.scope ||
		!b.key.SameActive(r.local) || !r.attached.pin.ValidFor(b.key) {
		return nil, ErrPairStale
	}
	if s.firstOnly {
		if !r.attached.firstChat() {
			return nil, ErrOutcome
		}
		if !s.allowFirstPair {
			return nil, nil
		}
	}
	id := r.attached.pin.Identity
	pos, err := pairOrder(b.key.Identity(), id)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	slot := b.slot(id)
	slot.reap()
	return &pairLink{
		book: b, slot: slot, conn: r, bound: r.attached,
		position: pos, revision: s.revision,
	}, nil
}

// Call before taking an individual record lock. A delayed cleanup,
// blocked carrier Close or unscheduled timer must not prolong ownership.
func (s *pairSlot) reap() {
	p := s.selected
	if p == nil {
		return
	}
	if !time.Now().Before(p.deadline) {
		p.end(context.DeadlineExceeded)
		return
	}
	if !p.mutual() {
		select {
		case <-p.link.conn.done:
			p.end(ErrRetired)
		default:
		}
	}
}

func (l *pairLink) retired() {
	if l == nil {
		return
	}
	l.book.mu.Lock()
	defer l.book.mu.Unlock()
	l.slot.reap()
	if l.request != nil {
		l.request.end(ErrRetired)
	}
	l.reply = nil
}

func (l *pairLink) current() bool {
	return l.revision >= l.slot.changed && l.book.revision != math.MaxUint64
}

// Both locks held. A detached or replaced session can only save the
// pairing after mutual confirmation. It cannot supply another exporter.
func (l *pairLink) check(pairOnly bool) (pairStatus, error) {
	if !l.current() {
		return pairStatus{}, ErrPairStale
	}
	return l.checkAttachment(pairOnly)
}

func (l *pairLink) checkAttachment(pairOnly bool) (pairStatus, error) {
	b, r, a := l.book, l.conn, l.bound
	if a.pin.Scope != b.scope || !a.pin.ValidFor(b.key) {
		return pairStatus{}, ErrPairStale
	}
	status, err := b.owner.status(a)
	if err != nil {
		return pairStatus{}, err
	}
	local := a.req.generation
	if a.side == listener {
		local = a.result.generation
	}
	restricted := a.result.outcome == recovery
	if local != status.generation || restricted != status.restricted ||
		status.suspended != (restricted && local != (generation{})) {
		return pairStatus{}, ErrPairStale
	}
	if r.out == nil {
		status.live = false
	} else if r.attached != a || !r.local.SameActive(b.key) {
		return pairStatus{}, ErrPairStale
	}
	if !pairOnly && !status.live {
		return pairStatus{}, ErrRetired
	}
	return status, nil
}
