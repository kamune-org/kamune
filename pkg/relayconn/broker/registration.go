package broker

import (
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/pkg/attest"
)

const matchWait = 30 * time.Second

var errLease = errors.New("no applicable broker lease")

// A local share capability only. The sole tagged implementation
// clears the invitation in memory without I/O or application code.
type offerOwner interface{ discard() }

// Presence is separate from the digest value. An explicit complete
// expectation is an additional constraint. Neither travels on KBRK.
type inviter struct {
	redacted
	expected attest.PublicIdentity
	digest   [32]byte
	present  bool
}

func (i *inviter) consistent() bool {
	if !i.present {
		return false
	}
	if i.expected == (attest.PublicIdentity{}) {
		return true
	}
	fp, err := i.expected.PeerFingerprint()
	return err == nil && fp == i.digest
}

// One client registration, serialized by its owner. No independent
// timer or packet reader. The owner must open and correlate replies,
// recheck current trust, policy, channel and ownership, then sample
// time and apply the transition under the same serialization. Any
// cancellation or loss of eligibility calls stop in that order too.
type registration struct {
	redacted
	report             *matchReport
	offer              offerOwner
	link               invitation.Window
	hard, discovery    time.Time
	last, sent         time.Time
	wait, lease, renew time.Time
	assoc              association
}

// First Register transmission on a verified channel. The caller holds
// the channel lock. Age starts at first Confirm, never at Register.
// A shared listener has no per-attempt discovery limit here.
func (c *channelState) registration(
	now time.Time, op operation, policy addressPolicy,
	link invitation.Window, discovery time.Time,
) (*registration, error) {
	if !c.client || c.keys == nil || c.id == (wireID{}) ||
		!c.limits.live(c.start, c.active, now) {
		return nil, errClosed
	}
	self := readAddress(c.observed[:])
	if self.Port() == 0 || policy.broker != c.route.remote ||
		!policy.broker.IsValid() {
		return nil, errSource
	}
	if op.kind != opRegister {
		return nil, errOperation
	}
	body, err := op.encode(c2S, op.use)
	if err != nil {
		return nil, err
	}
	clear(body)
	if op.use == useOnce {
		if !link.Matches(op.created, op.expiry, op.instance.value) {
			return nil, errAssociation
		}
	} else if link != (invitation.Window{}) {
		return nil, errAssociation
	}
	r := &registration{
		assoc: association{
			addresses: policy, channel: c.id, self: self,
			register: op, current: op,
		},
		hard:      c.start.Add(time.Duration(c.limits.age) * time.Second),
		discovery: discovery, link: link, sent: now,
		wait: now.Add(matchWait),
	}
	if err := r.check(now); err != nil {
		return nil, err
	}
	return r, nil
}

// Keep correlation for a possible acknowledgment only. Zero wait
// marks a terminal registration, including after first delivery.
func (r *registration) stop() {
	r.wait = time.Time{}
	r.link = invitation.Window{}
	r.endLease()
}

func (r *registration) unshare() {
	if r.offer != nil {
		r.offer.discard()
		r.offer = nil
	}
}

func (r *registration) endLease() {
	if r.report != nil && !r.lease.IsZero() {
		r.report.self.notify()
	}
	r.unshare()
	r.assoc.register.rid, r.assoc.current.rid = routingID{}, routingID{}
	r.sent, r.lease, r.renew = time.Time{}, time.Time{}, time.Time{}
}

// Apply all cutoffs on both sweeps and transitions. A lease ending
// before the wait leaves just the chance to receive an earlier match.
// Only read wait, lease and renew after a successful check.
func (r *registration) check(now time.Time) error {
	if r.wait.IsZero() {
		return errClosed
	}
	end := r.hard
	if !r.discovery.IsZero() && r.discovery.Before(end) {
		end = r.discovery
	}
	if r.assoc.register.use == useOnce {
		cutoff, err := r.link.Until(now)
		if err != nil {
			r.stop()
			return err
		}
		if cutoff.Before(end) {
			end = cutoff
		}
	}
	if now.IsZero() || now.Before(r.last) {
		r.stop()
		return errClock
	}
	r.last = now
	if end.Before(r.wait) {
		r.wait = end
	}
	if !now.Before(r.wait) {
		r.stop()
		return errExpired
	}
	if !r.lease.IsZero() {
		if r.wait.Before(r.lease) {
			r.lease = r.wait
		}
		if !now.Before(r.lease) {
			r.endLease()
		} else if !r.renew.Before(r.lease) {
			r.renew = time.Time{}
		}
	}
	return nil
}

func (r *registration) paired() bool {
	return r.report != nil && r.report.self.pair != nil
}

// A lost response permits only the pending request in a fresh record.
// Never use a retransmission as a new lease or renewal origin.
func (r *registration) retry(now time.Time) (operation, error) {
	if err := r.check(now); err != nil {
		return operation{}, err
	}
	if r.sent.IsZero() {
		return operation{}, errLease
	}
	return r.assoc.current, nil
}

// First transmission of the next Refresh. The channel owner allocates
// fresh operation IDs. No parallel renewal or standing invitation dial.
func (r *registration) refresh(now time.Time, op operation) error {
	if err := r.check(now); err != nil {
		return err
	}
	if r.renew.IsZero() || now.Before(r.renew) {
		return errLease
	}
	a := &r.assoc
	if op.kind != opRefresh || op.create != a.register.create ||
		op.number != a.current.number+1 || op.operation == a.current.operation ||
		op.operation == a.register.operation || op.ref != a.ref {
		return errAssociation
	}
	body, err := op.encode(c2S, a.register.use)
	if err != nil {
		return err
	}
	clear(body)
	a.current, r.sent, r.renew = op, now, time.Time{}
	return nil
}

// The scheduler supplies one local jitter sample per interval. Clamp
// to 0..10 percent earlier, including zero for deterministic checks.
func renewal(
	reg operation, lease time.Duration, jitter uint8,
) time.Duration {
	interval := min(lease/2, 30*time.Second)
	if reg.role == roleDial {
		if reg.use == useOnce {
			return 0
		}
		interval = 5 * time.Second
	}
	return interval - interval*time.Duration(min(jitter, 10))/100
}

// Bind only an authenticated, correlated acceptance. A renewable
// listener lease cannot make an invitation outlive its channel.
func (r *registration) bind(now time.Time, o operation) error {
	a := &r.assoc
	if a.register.use == useOnce {
		if o.kind == opRegistered && a.register.role == roleListen {
			// Check UTC and the remaining monotonic age budget.
			expiry := time.Unix(int64(o.expiry), 0)
			if expiry.After(r.hard) || expiry.Sub(now) > r.hard.Sub(now) {
				r.stop()
				return invitation.ErrAcceptance
			}
		}
		if err := r.link.Bind(now, o.instance.value, o.expiry); err != nil {
			r.stop()
			return err
		}
		a.instance, a.expiry = o.instance, o.expiry
	}
	a.ref = o.ref
	return nil
}

func (r *registration) registered(
	now time.Time, channel wireID, o operation, jitter uint8,
) error {
	if err := r.check(now); err != nil {
		return err
	}
	if o.kind != opRegistered || o.lease == 0 ||
		!r.assoc.accepts(channel, o) {
		return errAssociation
	}
	if r.sent.IsZero() {
		return errLease
	}
	// Even a late reply closes this mutation. A later copy with
	// a longer lease cannot revive it or move the delivery window.
	origin := r.sent
	r.sent = time.Time{}
	if r.paired() {
		// Acknowledgment ends Register retries. Refresh and withdrawal
		// use only the registration reference.
		r.assoc.register.rid, r.assoc.current.rid = routingID{}, routingID{}
	}
	duration := time.Duration(o.lease) * time.Second
	lease := origin.Add(duration)
	if !now.Before(lease) {
		if r.lease.IsZero() {
			r.endLease()
		}
		return errLease
	}
	if err := r.bind(now, o); err != nil {
		return err
	}
	reg := r.assoc.register
	r.lease = lease
	if reg.role == roleListen {
		r.wait = lease.Add(matchWait)
	}
	if d := renewal(reg, duration, jitter); d > 0 {
		r.renew = origin.Add(d)
	}
	return r.check(now)
}

// Only the first timely delivery starts path timing. The lease and
// invitation deadlines do not apply to an already accepted path.
type matchDelivery struct {
	redacted
	inviter             inviter
	accepted, discovery time.Time
}

func (r *registration) matched(
	now time.Time, channel wireID, o operation,
) (matchDelivery, error) {
	if err := r.check(now); err != nil {
		return matchDelivery{}, err
	}
	a := &r.assoc
	if o.kind != opMatched || !a.accepts(channel, o) {
		return matchDelivery{}, errAssociation
	}
	if !a.addresses.permits(a.self, o.peer) {
		return matchDelivery{}, errDestination
	}
	if err := r.bind(now, o); err != nil {
		return matchDelivery{}, err
	}
	a.match, a.peer = o.match, o.peer
	r.stop()
	return matchDelivery{accepted: now, discovery: r.discovery}, nil
}
