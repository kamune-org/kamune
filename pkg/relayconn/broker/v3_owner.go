package broker

import (
	"container/list"
	"context"
	"errors"
	"maps"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
)

const v3HandleLimit = 256

var (
	errV3Uncertain = errors.New("broker outcome unknown")
	errV3Denied    = errors.New("broker registration refused")
)

// Only the tagged adapter implements this private check. It samples
// the decision instant and irrevocable loss signals. It must never
// enter a store transaction or call out to application code.
type v3ClientAuthority interface {
	decide(*v3ClientOwner) (time.Time, error)
}

// Static fixtures have no active authority. The tagged owner installs
// one before any record can be used.
type v3ClientBinding struct {
	v3Redacted
	authority v3ClientAuthority
	owner     *v3ClientOwner
	service   [32]byte
}

func (c *v3Channel) owned() bool {
	return c.binding != nil && c.binding.owner != nil
}

// One endpoint role and one immutable policy snapshot. The channel
// mutex serializes all transitions, including local revocation. A change
// of service authorization, socket or address policy retires this owner.
// Revoke one registration by cancelling that exact handle.
type v3ClientOwner struct {
	v3Redacted
	results  *v3Results
	c        *v3Channel
	live     map[uint64]*v3Task
	late     map[uint64]*list.Element
	wake     chan struct{}
	ended    chan struct{}
	active   list.List
	receipts list.List
	policy   v3AddressPolicy
	route    v3Route
	ids      v3Counters
	service  [32]byte
	role     byte
	loss     uint8
	renewal  uint8
	running  bool
	draining bool
}

// One local authorization for this exact request. Only test code
// supplies approvals. All copies spend the same permission. Keep
// retries inside the existing handle. Never reissue an invitation
// or restart discovery from an old permission.
type v3Permit struct {
	v3Redacted
	owner    *v3ClientOwner
	original v3Intent
}

type v3Intent struct {
	v3Redacted
	offer     v3OfferOwner
	pair      *v3RouteGuard
	peerOrder invitation.Attempt
	inviter   v3Inviter
	permit    *v3Permit
	link      invitation.Window
	discovery time.Time
	register  v3Operation
	service   [32]byte
}

// An opaque local capability. Never select a handle from a peer
// address, token, UI identifier or a caller-provided wire number.
// Cancellation closes done immediately. The separate one-result
// channel reports remote uncertainty even on silence or channel loss.
type v3Handle struct {
	v3Redacted
	report    *v3Report
	pair      *v3RouteGuard
	peerOrder invitation.Attempt
	done      chan struct{}
	settled   chan error
	cause     error
	create    uint64
}

func (h *v3Handle) finish(err error) {
	select {
	case <-h.done:
	default:
		h.cause = err
		close(h.done)
	}
}

type v3Task struct {
	v3Redacted
	handle  *v3Handle
	change  *v3Mutation
	watch   *list.Element
	inviter v3Inviter
}

func (c *v3Channel) own(
	role byte, service [32]byte, policy v3AddressPolicy,
) (*v3ClientOwner, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.client || c.owned() || c.binding == nil ||
		c.tx.records != 0 || c.rx.records != 0 ||
		service == [32]byte{} || service != c.binding.service {
		return nil, errV3Trust
	}
	if (role != v3Listen && role != v3Dial) ||
		policy.broadcasts == nil || policy.broker != c.route.remote {
		return nil, errV3Source
	}
	if err := c.check(false); err != nil {
		return nil, err
	}
	policy.broadcasts = maps.Clone(policy.broadcasts)
	o := &v3ClientOwner{
		c: c, route: c.route, policy: policy, service: service, role: role,
		live: make(map[uint64]*v3Task), late: make(map[uint64]*list.Element),
		wake: make(chan struct{}, 1), ended: make(chan struct{}),
		loss: 20, renewal: 10,
	}
	c.binding.owner = o
	if c.binding.authority != nil {
		if err := o.check(); err != nil {
			return nil, err
		}
	}
	return o, nil
}

func (o *v3ClientOwner) signal() {
	if o.results != nil {
		select {
		case o.results.alarm <- struct{}{}:
		default:
		}
	}
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

func (o *v3ClientOwner) check() error {
	_, err := o.current()
	return err
}

// Use a single service decision instant for local route and timer checks.
func (o *v3ClientOwner) current() (time.Time, error) {
	c := o.c
	if !c.owned() || c.binding.owner != o {
		return time.Time{}, errV3Closed
	}
	if c.route != o.route || c.binding.service != o.service {
		c.retire()
		return time.Time{}, errV3Trust
	}
	at, err := c.checkedAt(false)
	if err != nil {
		return time.Time{}, err
	}
	return o.authorize(at, c.active)
}

// Recheck under the channel lock at the release or delivery decision.
// A pending seal cannot renew an idle deadline before that decision.
func (o *v3ClientOwner) authorize(at, previous time.Time) (time.Time, error) {
	c := o.c
	if c.binding.authority == nil {
		return at, nil
	}
	now, err := c.binding.authority.decide(o)
	if err != nil || now.Before(at) || !c.limits.live(c.start, previous, now) {
		c.retire()
		return time.Time{}, errV3Trust
	}
	return now, nil
}

// Called only by channel retirement. A lost channel cannot confirm
// a withdrawal or prove that a previous request did not commit.
func (o *v3ClientOwner) retire() {
	select {
	case <-o.ended:
		return
	default:
		close(o.ended)
	}
	o.stopAdmission()
	for _, t := range o.live {
		t.change.reg.stop()
		t.handle.pair.release()
		t.settle(errV3Uncertain)
	}
	if o.results != nil {
		for h := range o.results.waiting {
			o.abandon(h)
		}
	}
	clear(o.live)
	clear(o.late)
	o.active.Init()
	o.receipts.Init()
	o.signal()
}

func (o *v3ClientOwner) close() {
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	if o.c.owned() && o.c.binding.owner == o {
		o.c.retire()
	}
}

// A suppressed handoff cannot buy idle time or refund the sequence.
// A new client request requires capacity to await its outcome.
func (o *v3ClientOwner) seal(
	w *v3BrokerWriter, op v3Operation, use byte, commit func(time.Time) error,
) (v3Handoff, error) {
	if err := o.canWrite(w); err != nil {
		return v3Handoff{}, err
	}
	body, err := op.encode(v3C2S, use)
	if err != nil {
		return v3Handoff{}, err
	}
	if w != nil {
		w.sealed = true
	}
	c := o.c
	active := c.active
	wire, err := c.sealLocked(o.route, body)
	clear(body)
	if err != nil {
		return v3Handoff{}, err
	}
	if c.keys == nil {
		err = errV3Closed
	} else {
		var at time.Time
		at, err = o.authorize(c.active, active)
		if err == nil && w != nil {
			err = w.check(at)
		}
		if err == nil {
			err = commit(at)
			c.active = at
		}
	}
	if err != nil {
		clear(wire)
		c.active = active
		return v3Handoff{}, err
	}
	return v3Handoff{route: o.route, wire: wire}, nil
}

// Static fixtures alone can seal into an abstract handoff. A pinned
// channel needs the writer for its exact endpoint at every transition.
func (o *v3ClientOwner) canWrite(w *v3BrokerWriter) error {
	if w == nil {
		if o.c.binding.authority != nil {
			return errV3Flight
		}
		return nil
	}
	if w.endpoint == nil || w.sealed || w.sent || w.endpoint.route != o.route ||
		o.c.binding.authority == nil {
		return errV3Flight
	}
	return w.check(o.c.clock.Now())
}

func (o *v3ClientOwner) begin(
	req v3Intent,
) (*v3Handle, v3Handoff, error) {
	return o.beginWrite(nil, req)
}

func (o *v3ClientOwner) beginWrite(
	w *v3BrokerWriter, req v3Intent,
) (*v3Handle, v3Handoff, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	now, err := o.current()
	if err != nil {
		return nil, v3Handoff{}, err
	}
	if err := o.canWrite(w); err != nil {
		return nil, v3Handoff{}, err
	}
	if o.draining {
		return nil, v3Handoff{}, errV3Closed
	}
	op := req.register
	if req.service != o.service || op.role != o.role {
		return nil, v3Handoff{}, errV3Trust
	}
	if op.kind != v3Register || op.v3Tuple != (v3Tuple{}) {
		return nil, v3Handoff{}, errV3Operation
	}
	if req.permit == nil || req.permit.owner != o ||
		req != req.permit.original {
		return nil, v3Handoff{}, errV3Trust
	}
	if req.peerOrder != (invitation.Attempt{}) &&
		(op.use != v3Once || o.results == nil || c.binding.authority == nil) {
		return nil, v3Handoff{}, errV3Trust
	}
	if req.offer != nil && (op.use != v3Once || o.role != v3Listen) ||
		req.inviter != (v3Inviter{}) && (op.use != v3Once || o.role != v3Dial ||
			!req.inviter.consistent()) {
		return nil, v3Handoff{}, errV3Trust
	}
	if err := o.checkOrder(&req, now); err != nil {
		return nil, v3Handoff{}, err
	}
	if req.pair == nil && (o.full() || o.role == v3Dial && o.ids.create > 0) {
		return nil, v3Handoff{}, errV3Limit
	}
	req.permit.original = v3Intent{}
	op.v3Tuple, err = o.ids.createTuple()
	if err != nil {
		return nil, v3Handoff{}, err
	}
	r, err := c.registration(
		c.clock.Now(), op, o.policy, req.link, req.discovery,
	)
	if err != nil {
		return nil, v3Handoff{}, err
	}
	packet, err := o.seal(w, op, op.use, func(at time.Time) error {
		if err := req.pair.check(o, at); err != nil {
			return err
		}
		if g := req.pair; g != nil {
			when, err := g.path.reserve(o, w, op.create, at)
			if err != nil {
				return err
			}
			at = when
		}
		r.sent, r.wait = at, at.Add(v3MatchWait)
		return r.check(at)
	})
	if err != nil {
		r.stop()
		return nil, v3Handoff{}, err
	}
	h := &v3Handle{
		pair:      req.pair,
		peerOrder: req.peerOrder,
		done:      make(chan struct{}), settled: make(chan error, 1), create: op.create,
	}
	if h.pair != nil {
		h.pair.handle, h.pair.permit = h, nil
	}
	if o.results != nil {
		h.report = &v3Report{
			book: o.results, self: h, changed: make(chan struct{}),
			published: c.binding.authority == nil,
		}
	}
	r.report = h.report
	r.offer = req.offer
	t := &v3Task{handle: h, change: newMutationV3(r, o.loss), inviter: req.inviter}
	t.watch = o.active.PushBack(t)
	o.live[op.create] = t
	o.signal()
	return h, packet, nil
}

// The caller is released immediately. Only an idle, live lease can
// start a withdrawal. Cancellation never waits for its outcome.
func (o *v3ClientOwner) cancel(h *v3Handle) error {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := o.check(); err != nil {
		return err
	}
	if h == nil || o.results != nil && (!o.tracks(h) || !h.report.published) {
		return errV3Association
	}
	if o.abandon(h) {
		h.report.canceled = true
		return nil
	}
	t := o.live[h.create]
	if t == nil || t.handle != h || t.change.closing {
		return errV3Association
	}
	return o.cancelTask(t)
}

// Shutdown also withdraws an unpublished but acknowledged request.
func (o *v3ClientOwner) cancelTask(t *v3Task) error {
	return o.cancelTaskAt(t, o.c.clock.Now())
}

func (o *v3ClientOwner) cancelTaskAt(t *v3Task, now time.Time) error {
	h := t.handle
	h.pair.release()
	t.change.reg.unshare()
	if h.report != nil {
		h.report.canceled = true
	}
	h.finish(context.Canceled)
	h.notify()
	if !t.change.cancel(now) {
		o.finish(t, now, errV3Uncertain, true)
		return errV3Uncertain
	}
	o.signal()
	return nil
}

func (o *v3ClientOwner) finish(
	t *v3Task, now time.Time, cause error, remember bool,
) {
	h := t.handle
	r := t.change.reg
	r.stop()
	o.active.Remove(t.watch)
	delete(o.live, h.create)
	t.settle(cause)
	o.releaseSettled(h)
	o.signal()
	if remember {
		o.remember(r.assoc, now)
	}
}
