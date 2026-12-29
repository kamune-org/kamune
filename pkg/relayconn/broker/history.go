package broker

import (
	"container/list"
	"time"
)

// Creation IDs increase at the sender, but UDP can reorder independent
// registrations. The bitmap covers the most recent 256 positions.
// Evicting a position raises the rejection floor. Neither a gap nor a
// jump can cause work proportional to an untrusted ID.
type v3Creates struct {
	top  uint64
	seen [4]uint64
}

// As with record replay, change only a copy until commit.
func (w v3Creates) admit(id uint64) (v3Creates, bool) {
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
	v3ResultCharge = 1024
	v3SweepBatch   = 64
)

type v3HistoryLimits struct {
	ids, results, perChannel int
	bytes, channelBytes      int
	retention                time.Duration
}

func historyCapsV3() v3HistoryLimits {
	return v3HistoryLimits{
		ids: 1 << 22, results: 200000, perChannel: 1024,
		bytes: 192 << 20, channelBytes: 1 << 20, retention: time.Minute,
	}
}

// The service owner serializes all channels under one registry lock.
// Channel transitions also take the channel lock, always after the
// registry lock. No application callbacks or socket operations may
// run within these transitions.
type v3History struct {
	v3Redacted
	channels map[*v3Channel]*v3Journal
	last     time.Time
	recent   list.List
	limits   v3HistoryLimits
	count    int
	failed   bool
}

func newHistoryV3(l v3HistoryLimits) (*v3History, error) {
	if l.ids < 1 || l.results < 1 || l.perChannel < 1 ||
		l.bytes < v3ResultCharge || l.channelBytes < v3ResultCharge ||
		l.retention <= 0 {
		return nil, errV3Limit
	}
	l.results = min(l.results, l.bytes/v3ResultCharge)
	l.perChannel = min(l.perChannel, l.channelBytes/v3ResultCharge)
	return &v3History{
		channels: make(map[*v3Channel]*v3Journal), limits: l,
	}, nil
}

// IDs are scoped to a verified channel instance. They need not be
// consecutive. The key and original tuple survive every cache eviction.
type v3Journal struct {
	v3Redacted
	history *v3History
	channel *v3Channel
	ids     map[uint64]v3Prior
	recent  list.List
	creates v3Creates
}

type v3Prior struct {
	cached         *v3Cached
	create, number uint64
}

type v3Cached struct {
	v3Redacted
	journal       *v3Journal
	local, shared *list.Element
	request       v3Operation
	result        v3Outcome
}

// Always seal the operation under a fresh outbound record sequence.
// Keep the original commitment time for accounting, never a new lease.
type v3Outcome struct {
	v3Redacted
	committed time.Time
	body      v3Operation
	use       byte
}

// Owned by the live registration independently of cache retention.
type v3Serial struct {
	v3Redacted
	journal *v3Journal
	origin  v3Operation
	ref     v3Ref
	number  uint64
}

func (h *v3History) attach(c *v3Channel) (*v3Journal, error) {
	if h.failed || c == nil || c.keys == nil || c.client ||
		c.id == (v3ID{}) || h.channels[c] != nil {
		return nil, errV3Closed
	}
	j := &v3Journal{
		history: h, channel: c, ids: make(map[uint64]v3Prior),
	}
	h.channels[c] = j
	return j, nil
}

// Retirement is irreversible. The owner removes the channel's live
// slots in the same transition before releasing the registry lock.
func (j *v3Journal) retire() {
	if j.channel == nil {
		return
	}
	j.channel.retire()
	for j.recent.Len() != 0 {
		discardOldestV3(&j.recent)
	}
	delete(j.history.channels, j.channel)
	j.history.count -= len(j.ids)
	*j = v3Journal{}
}

func (e *v3Cached) discard() {
	j := e.journal
	id := e.request.operation
	prior := j.ids[id]
	prior.cached = nil
	j.ids[id] = prior
	j.recent.Remove(e.local)
	j.history.recent.Remove(e.shared)
	*e = v3Cached{}
}

func discardOldestV3(q *list.List) {
	q.Front().Value.(*v3Cached).discard()
}

// Run on the independent sweep and before each transaction. A backlog
// can wait another batch because a lookup checks its own age too.
func (h *v3History) sweep(now time.Time) error {
	if h.failed || now.IsZero() || now.Before(h.last) {
		h.failed = true
		return errV3Clock
	}
	h.last = now
	for range v3SweepBatch {
		first := h.recent.Front()
		if first == nil {
			break
		}
		e := first.Value.(*v3Cached)
		if now.Sub(e.result.committed) < h.limits.retention {
			break
		}
		e.discard()
	}
	return nil
}

func (j *v3Journal) record(op v3Operation, result v3Outcome) {
	h := j.history
	h.count++
	// Matched has its own delivery deadline and both original
	// requests. The general cache must never outlive that result.
	if result.body.kind == v3Matched {
		j.ids[op.operation] = v3Prior{create: op.create, number: op.number}
		return
	}
	if j.recent.Len() == h.limits.perChannel {
		discardOldestV3(&j.recent)
	}
	if h.recent.Len() == h.limits.results {
		discardOldestV3(&h.recent)
	}
	e := &v3Cached{journal: j, request: op, result: result}
	e.local = j.recent.PushBack(e)
	e.shared = h.recent.PushBack(e)
	j.ids[op.operation] = v3Prior{e, op.create, op.number}
}

func refusalV3(t v3Tuple, reason byte) v3Operation {
	return v3Operation{kind: v3Refused, v3Tuple: t, reason: reason}
}

func (j *v3Journal) repeat(
	now time.Time, op v3Operation, prior v3Prior, live *v3Serial,
) (v3Outcome, error) {
	if prior.create != op.create || prior.number != op.number {
		return v3Outcome{}, errV3Conflict
	}
	e := prior.cached
	if e != nil && now.Sub(e.result.committed) >= j.history.limits.retention {
		e.discard()
		e = nil
	}
	if e != nil {
		if op != e.request {
			return v3Outcome{}, errV3Conflict
		}
		// The registry checks retained matches before this cache.
		// Never resurrect a lease after its live owner is gone.
		if e.result.body.kind != v3Registered ||
			live != nil && live.ref == e.result.body.ref {
			return e.result, nil
		}
	}
	return v3Outcome{body: refusalV3(op.v3Tuple, v3Unknown)}, nil
}

// Check before preparing a fresh identifier or reserving a slot.
// Only a zero result with no error permits a new mutation.
func (j *v3Journal) preflight(
	now time.Time, op v3Operation, live *v3Serial,
) (v3Outcome, error) {
	c, h := j.channel, j.history
	if c == nil || c.keys == nil {
		return v3Outcome{}, errV3Closed
	}
	if err := h.sweep(now); err != nil {
		return v3Outcome{}, err
	}
	if !c.limits.live(c.start, c.active, now) {
		c.retire()
		return v3Outcome{}, errV3Expired
	}
	if !op.validTuple(v3C2S) || op.kind == v3Ack {
		return v3Outcome{}, errV3Operation
	}
	if live != nil && (live.journal != j || live.origin.create != op.create) {
		return v3Outcome{}, errV3Association
	}
	if prior, ok := j.ids[op.operation]; ok {
		return j.repeat(now, op, prior, live)
	}
	if h.count >= h.limits.ids || uint64(len(j.ids)) >= c.limits.records {
		// No admission, no definitive reply and no forgotten IDs.
		return v3Outcome{}, errV3Limit
	}
	if op.kind == v3Register {
		if _, ok := j.creates.admit(op.create); !ok || live != nil {
			return v3Outcome{}, errV3Conflict
		}
	} else if live == nil || live.ref != op.ref || live.number+1 != op.number {
		return v3Outcome{}, errV3Association
	}
	return v3Outcome{}, nil
}

// Retiring a slot leaves the operation IDs, never its old grants.
// Walk only the bounded channel queue, including any cached refreshes.
func (j *v3Journal) forgetGrants(create uint64) {
	for item := j.recent.Front(); item != nil; {
		next := item.Next()
		e := item.Value.(*v3Cached)
		if e.request.create == create && e.result.body.kind == v3Registered {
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
func (j *v3Journal) apply(
	now time.Time, op v3Operation, live *v3Serial,
	commit func() (v3Operation, error),
) (v3Outcome, error) {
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
		return v3Outcome{}, err
	}
	if live != nil {
		live.number = op.number
	} else {
		j.creates, _ = j.creates.admit(op.create)
	}
	result := v3Outcome{committed: now, body: body, use: use}
	j.record(op, result)
	return result, nil
}
