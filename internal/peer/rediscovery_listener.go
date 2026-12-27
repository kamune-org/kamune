package peer

import (
	"context"
	"math"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// RFC010 §9.3. One table per local owner. Each wait spans an entire
// stable listener window, including retries and backoff. A revision
// names one exact selection of pair, service and listener, independent
// of individual registrations. Never promote a ticket into a revision.
//
// This lock is a leaf below admission and owner locks. No I/O, waiting,
// owner callbacks or session reservations here. The clock is local.
type sharedWaits struct {
	routingSecret
	now      func() time.Time
	waits    map[sessionID]*listenerWait
	hellos   map[*provisionalHello]*listenerWait
	sequence uint64
	capacity int
	mu       sync.Mutex
	closed   bool
}

type listenerRevision struct {
	self     *listenerRevision
	stopped  chan struct{}
	selected *selectedListener
	table    *sharedWaits
	unknown  []*provisionalHello // receipt order, under table.mu
	retired  bool
}

type waitResult byte

const (
	waitInterrupted waitResult = iota + 1
	waitStopped
	waitAttached
)

// A sequence breaks ties between events in the same clock tick,
// including cancellation and reissue of the same prior ID.
type listenerStamp struct {
	at    time.Time
	route *listenerRevision
	order uint64
}

type listenerWait struct {
	routingSecret
	search *ownedSearch
	bound  *provisionalHello
	done   chan struct{}
	end    time.Time
	listenerStamp
	id     sessionID
	result waitResult // published once on close(done)
}

// The hello itself has no prior ID and no authority. Keep at most one
// entry per admitted connection, never a list of candidate IDs.
type provisionalHello struct{ listenerStamp }

func newSharedWaits(b budgets) *sharedWaits {
	return &sharedWaits{
		now: time.Now, waits: make(map[sessionID]*listenerWait),
		hellos:   make(map[*provisionalHello]*listenerWait),
		capacity: b.hello + b.auth, // includes finishing
	}
}

// Bind the mutable queue to this exact handle. A copied revision
// cannot share a backing slice or outlive retirement of its original.
func (t *sharedWaits) selection() *listenerRevision {
	s := &listenerRevision{table: t, stopped: make(chan struct{})}
	s.self = s
	return s
}

func (t *sharedWaits) current(s *listenerRevision) bool {
	return !t.closed && s != nil && s.self == s && s.table == t &&
		!s.retired && (s.selected == nil || s.selected.active())
}

func (t *sharedWaits) stamp(s *listenerRevision, now time.Time) listenerStamp {
	t.sequence++
	return listenerStamp{at: now, route: s, order: t.sequence}
}

// Open once, when entering the stable listener phase. Keep the
// original absolute deadline. Do not reopen on a new registration.
// Start and hello samples both happen under the table lock.
func (t *sharedWaits) openLocked(
	start listenerStamp, id sessionID, end time.Time,
) (*listenerWait, error) {
	if !id.valid() || !t.current(start.route) {
		return nil, ErrRouting
	}
	if t.waits[id] != nil {
		return nil, peerstate.ErrBusy
	}
	if len(t.waits) >= peerstate.SessionLimit || t.sequence == math.MaxUint64 {
		return nil, ErrAdmission
	}
	if !start.at.Before(end) {
		return nil, context.DeadlineExceeded
	}
	if start.at.IsZero() || end.Sub(start.at) > stableBudget ||
		start.order > t.sequence {
		return nil, ErrState
	}
	t.sequence++
	w := &listenerWait{
		listenerStamp: start,
		end:           end, id: id, done: make(chan struct{}),
	}
	t.waits[id] = w
	return w, nil
}

// At validated ClientHello before any worker queue, under admission.
// The caller still enforces all other RFC007 checks and budgets.
// Admission holds this table's lock through the final clock sample.
func (t *sharedWaits) helloLocked(
	s *listenerRevision, now, deadline time.Time, old *provisionalHello,
) (*provisionalHello, error) {
	if !t.current(s) {
		return nil, ErrRouting
	}
	// Only an unresolved victim from this table frees capacity.
	bound, found := t.hellos[old]
	swap := found && bound == nil
	if !swap && len(t.hellos) >= t.capacity || t.sequence == math.MaxUint64 {
		return nil, ErrAdmission
	}
	if now.IsZero() || !now.Before(deadline) {
		return nil, context.DeadlineExceeded
	}
	if swap {
		t.removeUnknown(old)
	}
	h := &provisionalHello{t.stamp(s, now)}
	t.hellos[h] = nil
	s.unknown = append(s.unknown, h)
	if swap {
		t.resolved(old)
	}
	return h, nil
}

// Remove only a previously checked, unresolved connection. Keep the
// remaining hellos ordered even when flight 3 arrives out of order.
func (t *sharedWaits) removeUnknown(h *provisionalHello) {
	live := h.route.unknown
	i := slices.Index(live, h)
	h.route.unknown = slices.Delete(live, i, i+1)
	if len(h.route.unknown) == 0 {
		h.route.unknown = nil
	}
	delete(t.hellos, h)
}

func (w *listenerWait) timely(h *provisionalHello) bool {
	return w.route == h.route && w.order < h.order &&
		!h.at.Before(w.at) && h.at.Before(w.end)
}

func (t *sharedWaits) end(w *listenerWait, result waitResult) {
	delete(t.waits, w.id)
	if w.bound != nil {
		delete(t.hellos, w.bound)
		w.bound = nil
	}
	w.result = result
	close(w.done)
}

// At expiry stop initiating work. A bound connection or an unresolved
// timely hello may still finish, even if the timer was delayed.
func (t *sharedWaits) expireLocked(w *listenerWait, now time.Time) {
	if w.bound != nil {
		return
	}
	// The last unknown can retire before the waiter wakes. A caller
	// or route cancellation still takes precedence over phase expiry.
	if !t.current(w.route) || w.search != nil && w.search.signalsAt(now) != nil {
		t.end(w, waitStopped)
		return
	}
	if now.Before(w.end) {
		return
	}
	// Both time and order are monotonic on this selection. The first
	// unresolved hello after registration is sufficient to decide.
	live := w.route.unknown
	i := sort.Search(len(live), func(i int) bool {
		return live[i].order > w.order
	})
	if i < len(live) && w.timely(live[i]) {
		return
	}
	t.end(w, waitInterrupted)
}

// A delayed timer for an earlier window cannot close a successor.
func (t *sharedWaits) expire(w *listenerWait) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w != nil && t.waits[w.id] == w {
		t.expireLocked(w, t.now())
	}
}

func (t *sharedWaits) stop(w *listenerWait) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w != nil && t.waits[w.id] == w {
		t.end(w, waitStopped)
	}
}

// Authoritative disable, cancellation or revision change affects the
// selection, including unknowns. A single chat's expiry never does.
func (t *sharedWaits) retire(s *listenerRevision) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s == nil || s.self != s || s.table != t || s.retired {
		return
	}
	s.retireLocked()
	for _, w := range t.waits {
		if w.route == s {
			t.end(w, waitStopped)
		}
	}
	for h := range t.hellos {
		if h.route == s {
			delete(t.hellos, h)
		}
	}
}

// Publish retirement even to a standing New request that has already
// removed its provisional hello from the table.
func (s *listenerRevision) retireLocked() {
	if !s.retired {
		s.retired = true
		s.unknown = nil
		close(s.stopped)
	}
}
