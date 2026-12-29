package broker

import (
	"container/list"
	"time"
)

// Creation IDs increase at the sender, but UDP can reorder independent
// registrations. The bitmap covers the most recent 256 positions.
// Evicting a position raises the rejection floor. Neither a gap nor a
// jump can cause work proportional to an untrusted ID.
type creates struct {
	top  uint64
	seen [4]uint64
}

// As with record replay, change only a copy until commit.
func (w creates) admit(id uint64) (creates, bool) {
	if id == 0 {
		return w, false
	}
	if id > w.top {
		advance := id - w.top
		w.top = id
		old := w.seen
		w.seen = [4]uint64{}
		words, bits := advance/64, advance%64
		for i := words; i < 4; i++ {
			w.seen[i] = old[i-words] << bits
			if i > words {
				w.seen[i] |= old[i-words-1] >> (64 - bits)
			}
		}
	}
	delta := w.top - id
	if delta >= 256 {
		return w, false
	}
	word, bit := delta/64, uint64(1)<<(delta%64)
	if w.seen[word]&bit != 0 {
		return w, false
	}
	w.seen[word] |= bit
	return w, true
}

// A fixed charge for the decoded request, outcome and both queue
// links. Required operation IDs have a separate, non-evictable budget.
const (
	resultCharge = 1024
	sweepBatch   = 64
)

type historyLimits struct {
	ids, results, perChannel int
	bytes, channelBytes      int
	retention                time.Duration
}

func historyCaps() historyLimits {
	return historyLimits{
		ids: 1 << 22, results: 200000, perChannel: 1024,
		bytes: 192 << 20, channelBytes: 1 << 20, retention: time.Minute,
	}
}

// The service owner serializes all channels under one registry lock.
// Channel transitions also take the channel lock, always after the
// registry lock. No application callbacks or socket operations may
// run within these transitions.
type creationHistory struct {
	redacted
	channels map[*channelState]*channelJournal
	last     time.Time
	recent   list.List
	limits   historyLimits
	count    int
	failed   bool
}

func newHistory(l historyLimits) (*creationHistory, error) {
	if l.ids < 1 || l.results < 1 || l.perChannel < 1 ||
		l.bytes < resultCharge || l.channelBytes < resultCharge ||
		l.retention <= 0 {
		return nil, errLimit
	}
	l.results = min(l.results, l.bytes/resultCharge)
	l.perChannel = min(l.perChannel, l.channelBytes/resultCharge)
	return &creationHistory{
		channels: make(map[*channelState]*channelJournal), limits: l,
	}, nil
}

// IDs are scoped to a verified channel instance. They need not be
// consecutive. The key and original tuple survive every cache eviction.
type channelJournal struct {
	redacted
	history *creationHistory
	channel *channelState
	ids     map[uint64]prior
	recent  list.List
	creates creates
}

type prior struct {
	cached         *cached
	create, number uint64
}

type cached struct {
	redacted
	journal       *channelJournal
	local, shared *list.Element
	request       operation
	result        outcome
}

// Always seal the operation under a fresh outbound record sequence.
// Keep the original commitment time for accounting, never a new lease.
type outcome struct {
	redacted
	committed time.Time
	body      operation
	use       byte
}

// Owned by the live registration independently of cache retention.
type serial struct {
	redacted
	journal *channelJournal
	origin  operation
	ref     registrationRef
	number  uint64
}

func (h *creationHistory) attach(c *channelState) (*channelJournal, error) {
	if h.failed || c == nil || c.keys == nil || c.client ||
		c.id == (wireID{}) || h.channels[c] != nil {
		return nil, errClosed
	}
	j := &channelJournal{
		history: h, channel: c, ids: make(map[uint64]prior),
	}
	h.channels[c] = j
	return j, nil
}

// Retirement is irreversible. The owner removes the channel's live
// slots in the same transition before releasing the registry lock.
func (j *channelJournal) retire() {
	if j.channel == nil {
		return
	}
	j.channel.retire()
	for j.recent.Len() != 0 {
		discardOldest(&j.recent)
	}
	delete(j.history.channels, j.channel)
	j.history.count -= len(j.ids)
	*j = channelJournal{}
}

func (e *cached) discard() {
	j := e.journal
	id := e.request.operation
	prior := j.ids[id]
	prior.cached = nil
	j.ids[id] = prior
	j.recent.Remove(e.local)
	j.history.recent.Remove(e.shared)
	*e = cached{}
}

func discardOldest(q *list.List) {
	q.Front().Value.(*cached).discard()
}

// Run on the independent sweep and before each transaction. A backlog
// can wait another batch because a lookup checks its own age too.
func (h *creationHistory) sweep(now time.Time) error {
	if h.failed || now.IsZero() || now.Before(h.last) {
		h.failed = true
		return errClock
	}
	h.last = now
	for range sweepBatch {
		first := h.recent.Front()
		if first == nil {
			break
		}
		e := first.Value.(*cached)
		if now.Sub(e.result.committed) < h.limits.retention {
			break
		}
		e.discard()
	}
	return nil
}

func (j *channelJournal) record(op operation, result outcome) {
	h := j.history
	h.count++
	// Matched has its own delivery deadline and both original
	// requests. The general cache must never outlive that result.
	if result.body.kind == opMatched {
		j.ids[op.operation] = prior{create: op.create, number: op.number}
		return
	}
	if j.recent.Len() == h.limits.perChannel {
		discardOldest(&j.recent)
	}
	if h.recent.Len() == h.limits.results {
		discardOldest(&h.recent)
	}
	e := &cached{journal: j, request: op, result: result}
	e.local = j.recent.PushBack(e)
	e.shared = h.recent.PushBack(e)
	j.ids[op.operation] = prior{e, op.create, op.number}
}

func refusalFor(t opTuple, reason byte) operation {
	return operation{kind: opRefused, opTuple: t, reason: reason}
}

func (j *channelJournal) repeat(
	now time.Time, op operation, prior prior, live *serial,
) (outcome, error) {
	if prior.create != op.create || prior.number != op.number {
		return outcome{}, errConflict
	}
	e := prior.cached
	if e != nil && now.Sub(e.result.committed) >= j.history.limits.retention {
		e.discard()
		e = nil
	}
	if e != nil {
		if op != e.request {
			return outcome{}, errConflict
		}
		// The registry checks retained matches before this cache.
		// Never resurrect a lease after its live owner is gone.
		if e.result.body.kind != opRegistered ||
			live != nil && live.ref == e.result.body.ref {
			return e.result, nil
		}
	}
	return outcome{body: refusalFor(op.opTuple, unknown)}, nil
}

// Check before preparing a fresh identifier or reserving a slot.
// Only a zero result with no error permits a new mutation.
func (j *channelJournal) preflight(
	now time.Time, op operation, live *serial,
) (outcome, error) {
	c, h := j.channel, j.history
	if c == nil || c.keys == nil {
		return outcome{}, errClosed
	}
	if err := h.sweep(now); err != nil {
		return outcome{}, err
	}
	if !c.limits.live(c.start, c.active, now) {
		c.retire()
		return outcome{}, errExpired
	}
	if !op.validTuple(c2S) || op.kind == opAck {
		return outcome{}, errOperation
	}
	if live != nil && (live.journal != j || live.origin.create != op.create) {
		return outcome{}, errAssociation
	}
	if prior, ok := j.ids[op.operation]; ok {
		return j.repeat(now, op, prior, live)
	}
	if h.count >= h.limits.ids || uint64(len(j.ids)) >= c.limits.records {
		// No admission, no definitive reply and no forgotten IDs.
		return outcome{}, errLimit
	}
	if op.kind == opRegister {
		if _, ok := j.creates.admit(op.create); !ok || live != nil {
			return outcome{}, errConflict
		}
	} else if live == nil || live.ref != op.ref || live.number+1 != op.number {
		return outcome{}, errAssociation
	}
	return outcome{}, nil
}

// Retiring a slot leaves the operation IDs, never its old grants.
// Walk only the bounded channel queue, including any cached refreshes.
func (j *channelJournal) forgetGrants(create uint64) {
	for item := j.recent.Front(); item != nil; {
		next := item.Next()
		e := item.Value.(*cached)
		if e.request.create == create && e.result.body.kind == opRegistered {
			e.discard()
		}
		item = next
	}
}

// The caller has opened and strictly decoded a request, checked any
// terminal match, and selected only a current live owner. ACK uses the
// separate match history. commit is a synchronous registry transition.
// An error from it must precede all effects. After success no remaining
// operation may fail or release the lock before the outcome is recorded.
func (j *channelJournal) apply(
	now time.Time, op operation, live *serial,
	commit func() (operation, error),
) (outcome, error) {
	if result, err := j.preflight(now, op, live); err != nil ||
		result.body.kind != 0 {
		return result, err
	}
	use := op.use
	if live != nil {
		use = live.origin.use
	}
	body, err := commit()
	if err != nil {
		return outcome{}, err
	}
	if live != nil {
		live.number = op.number
	} else {
		j.creates, _ = j.creates.admit(op.create)
	}
	result := outcome{committed: now, body: body, use: use}
	j.record(op, result)
	return result, nil
}
