package broker

import (
	"container/list"
	"net/netip"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/clock"
)

type registryLimits struct {
	history                                historyLimits
	requests                               requestLimits
	lease                                  leasePolicy
	channels, entries, perChannel, matches int
	perIP, perNetwork                      int
	outbound, channelQueue                 int
	jitter                                 uint8
}

func registryCaps() registryLimits {
	return registryLimits{
		history: historyCaps(), requests: requestCaps(),
		lease:    leasePolicy{interval: time.Minute, invitation: 24 * time.Hour},
		channels: 4096, entries: 100000, perChannel: 256, matches: 32768,
		perIP: 256, perNetwork: 2048,
		outbound: 8192, channelQueue: 64, jitter: 20,
	}
}

// One service instance and one clock, shared with its channels.
// Always take mu before the channel locks. The service owner controls
// all channel transitions. No client credential, pin or token belongs
// here. The private setup service and tests attach verified channels.
type registry struct {
	redacted
	clock                       clock.Clock
	wake                        chan struct{}
	rates                       *rateMeters
	history                     *creationHistory
	byID                        map[wireID]*account
	waiting                     map[routingID]*registrationSlot
	refs                        map[registrationRef]bool
	instances                   map[instanceID]bool
	matches                     map[matchID]int
	ips                         map[netip.Addr]int
	networks                    map[netip.Prefix]int
	channels, entries, outbound list.List
	retries                     retryHeap
	ordinary                    int
	limits                      registryLimits
	mu                          sync.Mutex
	running, closed             bool
}

type account struct {
	redacted
	journal      *channelJournal
	slots        map[uint64]*registrationSlot
	pending      map[*dispatchTicket]*dispatch
	work, queued map[uint64]classCounts
	watch        *list.Element
	addr         netip.AddrPort
	network      netip.Prefix
	meter        rateMeter
	ordinary     int
}

// A slot either waits under a renewable lease or retains one immutable
// result. The latter consumes capacity until loss of this channel or W.
// Another channel's retirement cannot remove this recipient's result.
type registrationSlot struct {
	redacted
	owner  *account
	watch  *list.Element
	lease  *registrationLease
	notice *matchNotice
	serial serial
	grant  leaseGrant
}

type matchNotice struct {
	redacted
	pending  *dispatch
	due      time.Time
	result   outcome
	index    int
	attempts uint8
	acked    bool
}

func newRegistry(
	c clock.Clock, l registryLimits,
) (*registry, error) {
	if c == nil || !l.lease.valid() || l.jitter > 20 ||
		l.outbound < 2 || l.channelQueue < 2 ||
		min(l.channels, l.entries, l.perChannel, l.matches,
			l.perIP, l.perNetwork) <= 0 {
		return nil, errLimit
	}
	h, err := newHistory(l.history)
	if err != nil {
		return nil, err
	}
	return &registry{
		clock: c, limits: l, history: h, wake: make(chan struct{}, 1),
		rates:   newMeters(c.Now()),
		byID:    make(map[wireID]*account),
		waiting: make(map[routingID]*registrationSlot),
		refs:    make(map[registrationRef]bool), instances: make(map[instanceID]bool),
		matches: make(map[matchID]int), ips: make(map[netip.Addr]int),
		networks: make(map[netip.Prefix]int),
	}, nil
}

func (r *registry) attach(c *channelState) error {
	if c == nil {
		return errClosed
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	return r.attachLocked(c)
}

// The setup owner holds both locks through first Ready handoff.
func (r *registry) attachLocked(c *channelState) error {
	now := r.clock.Now()
	if err := r.history.sweep(now); err != nil {
		return err
	}
	if r.channels.Len() >= r.limits.channels {
		return errLimit
	}
	if r.closed || r.byID[c.id] != nil ||
		!c.limits.live(c.start, c.active, now) {
		return errClosed
	}
	addr := readAddress(c.observed[:])
	if addr.Port() == 0 || addr != c.route.remote {
		return errSource
	}
	j, err := r.history.attach(c)
	if err != nil {
		return err
	}
	a := &account{
		journal: j, slots: make(map[uint64]*registrationSlot), addr: addr,
		pending: make(map[*dispatchTicket]*dispatch),
		queued:  make(map[uint64]classCounts),
		network: networkPrefix(addr.Addr()),
	}
	a.watch = r.channels.PushBack(a)
	r.byID[c.id] = a
	return nil
}

// The caller holds both locks and has sampled time again at commit.
func (r *registry) current(a *account, now time.Time) bool {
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

func (r *registry) detach(c *channelState) {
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

func (r *registry) drop(a *account) {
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

func (r *registry) add(slot *registrationSlot) {
	a := slot.owner
	a.slots[slot.serial.origin.create] = slot
	r.refs[slot.serial.ref] = true
	slot.watch = r.entries.PushBack(slot)
}

func (r *registry) wait(slot *registrationSlot) {
	r.add(slot)
	r.waiting[slot.serial.origin.rid] = slot
	r.ips[slot.owner.addr.Addr()]++
	r.networks[slot.owner.network]++
	if id := slot.grant.instance; id != (instanceID{}) {
		r.instances[id] = true
	}
}

func release[K comparable](counts map[K]int, key K) bool {
	if counts[key] == 1 {
		delete(counts, key)
		return true
	}
	counts[key]--
	return false
}

// Stop matching and renewal. A committed match transfers the instance
// reservation to its two results until the last recipient is removed.
func (r *registry) stopWaiting(s *registrationSlot) {
	delete(r.waiting, s.serial.origin.rid)
	release(r.ips, s.owner.addr.Addr())
	release(r.networks, s.owner.network)
	s.lease.retire()
	s.lease = nil
	s.serial.journal.forgetGrants(s.serial.origin.create)
}

func (r *registry) remove(s *registrationSlot) {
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
		if release(r.matches, body.match) {
			delete(r.instances, body.instance)
		}
	}
}

// Recheck a referenced entry even when sweep work remains. Capture
// the cause before retirement for a known elapsed invitation.
func (r *registry) check(s *registrationSlot, now time.Time) error {
	if s.notice == nil {
		if err := s.lease.live(now); err != nil {
			r.remove(s)
			return err
		}
	} else if now.Sub(s.notice.result.committed) >= matchWait {
		r.remove(s)
		return errExpired
	}
	return nil
}

// Rotate both queues so repeated short batches cannot starve a quiet
// owner. The independent timer driver runs outside these transitions.
func (r *registry) sweep() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock.Now()
	if err := r.history.sweep(now); err != nil {
		return err
	}
	r.expireReplies(now)
	for range min(r.channels.Len(), sweepBatch) {
		first := r.channels.Front()
		a := first.Value.(*account)
		c := a.journal.channel
		c.mu.Lock()
		if r.current(a, now) {
			r.advanceWindow(a, now)
			r.channels.MoveToBack(first)
		}
		c.mu.Unlock()
	}
	for range min(r.entries.Len(), sweepBatch) {
		first := r.entries.Front()
		if r.check(first.Value.(*registrationSlot), now) == nil {
			r.entries.MoveToBack(first)
		}
	}
	return nil
}
