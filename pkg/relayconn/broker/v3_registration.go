package broker

import (
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/pkg/attest"
)

const v3MatchWait = 30 * time.Second

var errV3Lease = errors.New("no applicable broker lease")

// A local share capability only. The sole tagged implementation
// clears the invitation in memory without I/O or application code.
type v3OfferOwner interface{ discard() }

// Presence is separate from the digest value. An explicit complete
// expectation is an additional constraint. Neither travels on KBRK.
type v3Inviter struct {
	v3Redacted
	expected attest.PublicIdentity
	digest   [32]byte
	present  bool
}

func (i *v3Inviter) consistent() bool {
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
type v3Registration struct {
	v3Redacted
	report             *v3Report
	offer              v3OfferOwner
	link               invitation.Window
	hard, discovery    time.Time
	last, sent         time.Time
	wait, lease, renew time.Time
	assoc              v3Association
}

// First Register transmission on a verified channel. The caller holds
// the channel lock. Age starts at first Confirm, never at Register.
// A shared listener has no per-attempt discovery limit here.
func (c *v3Channel) registration(
	now time.Time, op v3Operation, policy v3AddressPolicy,
	link invitation.Window, discovery time.Time,
) (*v3Registration, error) {
	if !c.client || c.keys == nil || c.id == (v3ID{}) ||
		!c.limits.live(c.start, c.active, now) {
		return nil, errV3Closed
	}
	self := readAddressV3(c.observed[:])
	if self.Port() == 0 || policy.broker != c.route.remote ||
		!policy.broker.IsValid() {
		return nil, errV3Source
	}
	if op.kind != v3Register {
		return nil, errV3Operation
	}
	body, err := op.encode(v3C2S, op.use)
	if err != nil {
		return nil, err
	}
	clear(body)
	if op.use == v3Once {
		if !link.Matches(op.created, op.expiry, op.instance.value) {
			return nil, errV3Association
		}
	} else if link != (invitation.Window{}) {
		return nil, errV3Association
	}
	r := &v3Registration{
		assoc: v3Association{
			addresses: policy, channel: c.id, self: self,
			register: op, current: op,
		},
		hard:      c.start.Add(time.Duration(c.limits.age) * time.Second),
		discovery: discovery, link: link, sent: now,
		wait: now.Add(v3MatchWait),
	}
	if err := r.check(now); err != nil {
		return nil, err
	}
	return r, nil
}

// Keep correlation for a possible acknowledgment only. Zero wait
// marks a terminal registration, including after first delivery.
func (r *v3Registration) stop() {
	r.wait = time.Time{}
	r.link = invitation.Window{}
	r.endLease()
}

func (r *v3Registration) unshare() {
	if r.offer != nil {
		r.offer.discard()
		r.offer = nil
	}
}

func (r *v3Registration) endLease() {
	if r.report != nil && !r.lease.IsZero() {
		r.report.self.notify()
	}
	r.unshare()
	r.assoc.register.rid, r.assoc.current.rid = v3RID{}, v3RID{}
	r.sent, r.lease, r.renew = time.Time{}, time.Time{}, time.Time{}
}

// Apply all cutoffs on both sweeps and transitions. A lease ending
// before the wait leaves just the chance to receive an earlier match.
// Only read wait, lease and renew after a successful check.
func (r *v3Registration) check(now time.Time) error {
	if r.wait.IsZero() {
		return errV3Closed
	}
	end := r.hard
	if !r.discovery.IsZero() && r.discovery.Before(end) {
		end = r.discovery
	}
	if r.assoc.register.use == v3Once {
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
		return errV3Clock
	}
	r.last = now
	if end.Before(r.wait) {
		r.wait = end
	}
	if !now.Before(r.wait) {
		r.stop()
		return errV3Expired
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

func (r *v3Registration) paired() bool {
	return r.report != nil && r.report.self.pair != nil
}

// A lost response permits only the pending request in a fresh record.
// Never use a retransmission as a new lease or renewal origin.
func (r *v3Registration) retry(now time.Time) (v3Operation, error) {
	if err := r.check(now); err != nil {
		return v3Operation{}, err
	}
	if r.sent.IsZero() {
		return v3Operation{}, errV3Lease
	}
	return r.assoc.current, nil
}

// First transmission of the next Refresh. The channel owner allocates
// fresh operation IDs. No parallel renewal or standing invitation dial.
func (r *v3Registration) refresh(now time.Time, op v3Operation) error {
	if err := r.check(now); err != nil {
		return err
	}
	if r.renew.IsZero() || now.Before(r.renew) {
		return errV3Lease
	}
	a := &r.assoc
	if op.kind != v3Refresh || op.create != a.register.create ||
		op.number != a.current.number+1 || op.operation == a.current.operation ||
		op.operation == a.register.operation || op.ref != a.ref {
		return errV3Association
	}
	body, err := op.encode(v3C2S, a.register.use)
	if err != nil {
		return err
	}
	clear(body)
	a.current, r.sent, r.renew = op, now, time.Time{}
	return nil
}

// The scheduler supplies one local jitter sample per interval. Clamp
// to 0..10 percent earlier, including zero for deterministic checks.
func renewalV3(
	reg v3Operation, lease time.Duration, jitter uint8,
) time.Duration {
	interval := min(lease/2, 30*time.Second)
	if reg.role == v3Dial {
		if reg.use == v3Once {
			return 0
		}
		interval = 5 * time.Second
	}
	return interval - interval*time.Duration(min(jitter, 10))/100
}

// Bind only an authenticated, correlated acceptance. A renewable
// listener lease cannot make an invitation outlive its channel.
func (r *v3Registration) bind(now time.Time, o v3Operation) error {
	a := &r.assoc
	if a.register.use == v3Once {
		if o.kind == v3Registered && a.register.role == v3Listen {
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

func (r *v3Registration) registered(
	now time.Time, channel v3ID, o v3Operation, jitter uint8,
) error {
	if err := r.check(now); err != nil {
		return err
	}
	if o.kind != v3Registered || o.lease == 0 ||
		!r.assoc.accepts(channel, o) {
		return errV3Association
	}
	if r.sent.IsZero() {
		return errV3Lease
	}
	// Even a late reply closes this mutation. A later copy with
	// a longer lease cannot revive it or move the delivery window.
	origin := r.sent
	r.sent = time.Time{}
	if r.paired() {
		// Acknowledgment ends Register retries. Refresh and withdrawal
		// use only the registration reference.
		r.assoc.register.rid, r.assoc.current.rid = v3RID{}, v3RID{}
	}
	duration := time.Duration(o.lease) * time.Second
	lease := origin.Add(duration)
	if !now.Before(lease) {
		if r.lease.IsZero() {
			r.endLease()
		}
		return errV3Lease
	}
	if err := r.bind(now, o); err != nil {
		return err
	}
	reg := r.assoc.register
	r.lease = lease
	if reg.role == v3Listen {
		r.wait = lease.Add(v3MatchWait)
	}
	if d := renewalV3(reg, duration, jitter); d > 0 {
		r.renew = origin.Add(d)
	}
	return r.check(now)
}

// Only the first timely delivery starts path timing. The lease and
// invitation deadlines do not apply to an already accepted path.
type v3Delivery struct {
	v3Redacted
	inviter             v3Inviter
	accepted, discovery time.Time
}

func (r *v3Registration) matched(
	now time.Time, channel v3ID, o v3Operation,
) (v3Delivery, error) {
	if err := r.check(now); err != nil {
		return v3Delivery{}, err
	}
	a := &r.assoc
	if o.kind != v3Matched || !a.accepts(channel, o) {
		return v3Delivery{}, errV3Association
	}
	if !a.addresses.permits(a.self, o.peer) {
		return v3Delivery{}, errV3Destination
	}
	if err := r.bind(now, o); err != nil {
		return v3Delivery{}, err
	}
	a.match, a.peer = o.match, o.peer
	r.stop()
	return v3Delivery{accepted: now, discovery: r.discovery}, nil
}
