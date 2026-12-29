package broker

import (
	"container/list"
	"net/netip"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/clock"
)

type v3RegistryLimits struct {
	history                                v3HistoryLimits
	requests                               v3RequestLimits
	lease                                  v3LeasePolicy
	channels, entries, perChannel, matches int
	perIP, perNetwork                      int
	outbound, channelQueue                 int
	jitter                                 uint8
}

func registryCapsV3() v3RegistryLimits {
	return v3RegistryLimits{
		history: historyCapsV3(), requests: requestCapsV3(),
		lease:    v3LeasePolicy{interval: time.Minute, invitation: 24 * time.Hour},
		channels: 4096, entries: 100000, perChannel: 256, matches: 32768,
		perIP: 256, perNetwork: 2048,
		outbound: 8192, channelQueue: 64, jitter: 20,
	}
}

// One service instance and one clock, shared with its channels.
// Always take mu before the channel locks. The service owner controls
// all channel transitions. No client credential, pin or token belongs
// here. The private setup service and tests attach verified channels.
type v3Registry struct {
	v3Redacted
	clock                       clock.Clock
	wake                        chan struct{}
	rates                       *v3Meters
	history                     *v3History
	byID                        map[v3ID]*v3Account
	waiting                     map[v3RID]*v3Slot
	refs                        map[v3Ref]bool
	instances                   map[v3Instance]bool
	matches                     map[v3Match]int
	ips                         map[netip.Addr]int
	networks                    map[netip.Prefix]int
	channels, entries, outbound list.List
	retries                     v3RetryHeap
	ordinary                    int
	limits                      v3RegistryLimits
	mu                          sync.Mutex
	running, closed             bool
}

type v3Account struct {
	v3Redacted
	journal      *v3Journal
	slots        map[uint64]*v3Slot
	pending      map[*v3Ticket]*v3Dispatch
	work, queued map[uint64]v3ClassCounts
	watch        *list.Element
	addr         netip.AddrPort
	network      netip.Prefix
	meter        v3Meter
	ordinary     int
}

// A slot either waits under a renewable lease or retains one immutable
// result. The latter consumes capacity until loss of this channel or W.
// Another channel's retirement cannot remove this recipient's result.
type v3Slot struct {
	v3Redacted
	owner  *v3Account
	watch  *list.Element
	lease  *v3Lease
	notice *v3Notice
	serial v3Serial
	grant  v3Grant
}

type v3Notice struct {
	v3Redacted
	pending  *v3Dispatch
	due      time.Time
	result   v3Outcome
	index    int
	attempts uint8
	acked    bool
}

func newRegistryV3(
	c clock.Clock, l v3RegistryLimits,
) (*v3Registry, error) {
	if c == nil || !l.lease.valid() || l.jitter > 20 ||
		l.outbound < 2 || l.channelQueue < 2 ||
		min(l.channels, l.entries, l.perChannel, l.matches,
			l.perIP, l.perNetwork) <= 0 {
		return nil, errV3Limit
	}
	h, err := newHistoryV3(l.history)
	if err != nil {
		return nil, err
	}
	return &v3Registry{
		clock: c, limits: l, history: h, wake: make(chan struct{}, 1),
		rates: newMetersV3(c.Now()),
		byID:  make(map[v3ID]*v3Account), waiting: make(map[v3RID]*v3Slot),
		refs: make(map[v3Ref]bool), instances: make(map[v3Instance]bool),
		matches: make(map[v3Match]int), ips: make(map[netip.Addr]int),
		networks: make(map[netip.Prefix]int),
	}, nil
}

func (r *v3Registry) attach(c *v3Channel) error {
	if c == nil {
		return errV3Closed
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	return r.attachLocked(c)
}

// The setup owner holds both locks through first Ready handoff.
func (r *v3Registry) attachLocked(c *v3Channel) error {
	now := r.clock.Now()
	if err := r.history.sweep(now); err != nil {
		return err
	}
	if r.channels.Len() >= r.limits.channels {
		return errV3Limit
	}
	if r.closed || r.byID[c.id] != nil ||
		!c.limits.live(c.start, c.active, now) {
		return errV3Closed
	}
	addr := readAddressV3(c.observed[:])
	if addr.Port() == 0 || addr != c.route.remote {
		return errV3Source
	}
	j, err := r.history.attach(c)
	if err != nil {
		return err
	}
	a := &v3Account{
		journal: j, slots: make(map[uint64]*v3Slot), addr: addr,
		pending: make(map[*v3Ticket]*v3Dispatch),
		queued:  make(map[uint64]v3ClassCounts),
		network: networkV3(addr.Addr()),
	}
	a.watch = r.channels.PushBack(a)
	r.byID[c.id] = a
	return nil
}

// The caller holds both locks and has sampled time again at commit.
func (r *v3Registry) current(a *v3Account, now time.Time) bool {
	c := a.journal.channel
	if c == nil {
		return false
	}
	if c.keys == nil || !c.limits.live(c.start, c.active, now) {
		r.drop(a)
		return false
	}
	return true
}

func (r *v3Registry) detach(c *v3Channel) {
	if c == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := r.byID[c.id]; a != nil && a.journal.channel == c {
		r.drop(a)
	}
}

func (r *v3Registry) drop(a *v3Account) {
	for _, p := range a.pending {
		r.release(p)
	}
	delete(r.byID, a.journal.channel.id)
	r.channels.Remove(a.watch)
	a.journal.retire()
	for _, slot := range a.slots {
		r.remove(slot)
	}
}

func (r *v3Registry) add(slot *v3Slot) {
	a := slot.owner
	a.slots[slot.serial.origin.create] = slot
	r.refs[slot.serial.ref] = true
	slot.watch = r.entries.PushBack(slot)
}

func (r *v3Registry) wait(slot *v3Slot) {
	r.add(slot)
	r.waiting[slot.serial.origin.rid] = slot
	r.ips[slot.owner.addr.Addr()]++
	r.networks[slot.owner.network]++
	if id := slot.grant.instance; id != (v3Instance{}) {
		r.instances[id] = true
	}
}

func releaseV3[K comparable](counts map[K]int, key K) bool {
	if counts[key] == 1 {
		delete(counts, key)
		return true
	}
	counts[key]--
	return false
}

// Stop matching and renewal. A committed match transfers the instance
// reservation to its two results until the last recipient is removed.
func (r *v3Registry) stopWaiting(s *v3Slot) {
	delete(r.waiting, s.serial.origin.rid)
	releaseV3(r.ips, s.owner.addr.Addr())
	releaseV3(r.networks, s.owner.network)
	s.lease.retire()
	s.lease = nil
	s.serial.journal.forgetGrants(s.serial.origin.create)
}

func (r *v3Registry) remove(s *v3Slot) {
	create := s.serial.origin.create
	if s.owner.slots[create] != s {
		return
	}
	delete(s.owner.slots, create)
	delete(r.refs, s.serial.ref)
	r.entries.Remove(s.watch)
	if s.notice == nil {
		r.stopWaiting(s)
		delete(r.instances, s.grant.instance)
	} else {
		r.stopDelivery(s)
		body := s.notice.result.body
		if releaseV3(r.matches, body.match) {
			delete(r.instances, body.instance)
		}
	}
}

// Recheck a referenced entry even when sweep work remains. Capture
// the cause before retirement for a known elapsed invitation.
func (r *v3Registry) check(s *v3Slot, now time.Time) error {
	if s.notice == nil {
		if err := s.lease.live(now); err != nil {
			r.remove(s)
			return err
		}
	} else if now.Sub(s.notice.result.committed) >= v3MatchWait {
		r.remove(s)
		return errV3Expired
	}
	return nil
}

// Rotate both queues so repeated short batches cannot starve a quiet
// owner. The independent timer driver runs outside these transitions.
func (r *v3Registry) sweep() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock.Now()
	if err := r.history.sweep(now); err != nil {
		return err
	}
	r.expireReplies(now)
	for range min(r.channels.Len(), v3SweepBatch) {
		first := r.channels.Front()
		a := first.Value.(*v3Account)
		c := a.journal.channel
		c.mu.Lock()
		if r.current(a, now) {
			r.advanceWindow(a, now)
			r.channels.MoveToBack(first)
		}
		c.mu.Unlock()
	}
	for range min(r.entries.Len(), v3SweepBatch) {
		first := r.entries.Front()
		if r.check(first.Value.(*v3Slot), now) == nil {
			r.entries.MoveToBack(first)
		}
	}
	return nil
}
