package broker

import (
	"container/list"
	"context"
	"errors"
	"maps"
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
)

const handleLimit = 256

var (
	errUncertain = errors.New("broker outcome unknown")
	errDenied    = errors.New("broker registration refused")
)

// Only the tagged adapter implements this private check. It samples
// the decision instant and irrevocable loss signals. It must never
// enter a store transaction or call out to application code.
type clientAuthority interface {
	decide(*clientOwner) (time.Time, error)
}

// Static fixtures have no active authority. The tagged owner installs
// one before any record can be used.
type clientBinding struct {
	redacted
	authority clientAuthority
	owner     *clientOwner
	service   [32]byte
}

func (c *channelState) owned() bool {
	return c.binding != nil && c.binding.owner != nil
}

// One endpoint role and one immutable policy snapshot. The channel
// mutex serializes all transitions, including local revocation. A change
// of service authorization, socket or address policy retires this owner.
// Revoke one registration by cancelling that exact handle.
type clientOwner struct {
	redacted
	results  *registrationResults
	c        *channelState
	live     map[uint64]*task
	late     map[uint64]*list.Element
	wake     chan struct{}
	ended    chan struct{}
	active   list.List
	receipts list.List
	policy   addressPolicy
	route    wireRoute
	ids      operationCounters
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
type permit struct {
	redacted
	owner    *clientOwner
	original intent
}

type intent struct {
	redacted
	offer     offerOwner
	pair      *routeGuard
	peerOrder invitation.Attempt
	inviter   inviter
	permit    *permit
	link      invitation.Window
	discovery time.Time
	register  operation
	service   [32]byte
}

// An opaque local capability. Never select a handle from a peer
// address, token, UI identifier or a caller-provided wire number.
// Cancellation closes done immediately. The separate one-result
// channel reports remote uncertainty even on silence or channel loss.
type registrationHandle struct {
	redacted
	report    *matchReport
	pair      *routeGuard
	peerOrder invitation.Attempt
	done      chan struct{}
	settled   chan error
	cause     error
	create    uint64
}

func (h *registrationHandle) finish(err error) {
	select {
	case <-h.done:
	default:
		h.cause = err
		close(h.done)
	}
}

type task struct {
	redacted
	handle  *registrationHandle
	change  *mutation
	watch   *list.Element
	inviter inviter
}

func (c *channelState) own(
	role byte, service [32]byte, policy addressPolicy,
) (*clientOwner, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.client || c.owned() || c.binding == nil ||
		c.tx.records != 0 || c.rx.records != 0 ||
		service == [32]byte{} || service != c.binding.service {
		return nil, errTrust
	}
	if (role != roleListen && role != roleDial) ||
		policy.broadcasts == nil || policy.broker != c.route.remote {
		return nil, errSource
	}
	if err := c.check(false); err != nil {
		return nil, err
	}
	policy.broadcasts = maps.Clone(policy.broadcasts)
	o := &clientOwner{
		c: c, route: c.route, policy: policy, service: service, role: role,
		live: make(map[uint64]*task), late: make(map[uint64]*list.Element),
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

func (o *clientOwner) signal() {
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

func (o *clientOwner) check() error {
	_, err := o.current()
	return err
}

// Use a single service decision instant for local route and timer checks.
func (o *clientOwner) current() (time.Time, error) {
	c := o.c
	if !c.owned() || c.binding.owner != o {
		return time.Time{}, errClosed
	}
	if c.route != o.route || c.binding.service != o.service {
		c.retire()
		return time.Time{}, errTrust
	}
	at, err := c.checkedAt(false)
	if err != nil {
		return time.Time{}, err
	}
	return o.authorize(at, c.active)
}

// Recheck under the channel lock at the release or delivery decision.
// A pending seal cannot renew an idle deadline before that decision.
func (o *clientOwner) authorize(at, previous time.Time) (time.Time, error) {
	c := o.c
	if c.binding.authority == nil {
		return at, nil
	}
	now, err := c.binding.authority.decide(o)
	if err != nil || now.Before(at) || !c.limits.live(c.start, previous, now) {
		c.retire()
		return time.Time{}, errTrust
	}
	return now, nil
}

// Called only by channel retirement. A lost channel cannot confirm
// a withdrawal or prove that a previous request did not commit.
func (o *clientOwner) retire() {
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
		t.settle(errUncertain)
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

func (o *clientOwner) close() {
	o.c.mu.Lock()
	defer o.c.mu.Unlock()
	if o.c.owned() && o.c.binding.owner == o {
		o.c.retire()
	}
}

// A suppressed handoff cannot buy idle time or refund the sequence.
// A new client request requires capacity to await its outcome.
func (o *clientOwner) seal(
	w *brokerWriter, op operation, use byte, commit func(time.Time) error,
) (recordHandoff, error) {
	if err := o.canWrite(w); err != nil {
		return recordHandoff{}, err
	}
	body, err := op.encode(c2S, use)
	if err != nil {
		return recordHandoff{}, err
	}
	if w != nil {
		w.sealed = true
	}
	c := o.c
	active := c.active
	wire, err := c.sealLocked(o.route, body)
	clear(body)
	if err != nil {
		return recordHandoff{}, err
	}
	if c.keys == nil {
		err = errClosed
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
		return recordHandoff{}, err
	}
	return recordHandoff{route: o.route, wire: wire}, nil
}

// Static fixtures alone can seal into an abstract handoff. A pinned
// channel needs the writer for its exact endpoint at every transition.
func (o *clientOwner) canWrite(w *brokerWriter) error {
	if w == nil {
		if o.c.binding.authority != nil {
			return errFlight
		}
		return nil
	}
	if w.endpoint == nil || w.sealed || w.sent || w.endpoint.route != o.route ||
		o.c.binding.authority == nil {
		return errFlight
	}
	return w.check(o.c.clock.Now())
}

func (o *clientOwner) begin(
	req intent,
) (*registrationHandle, recordHandoff, error) {
	return o.beginWrite(nil, req)
}

func (o *clientOwner) beginWrite(
	w *brokerWriter, req intent,
) (*registrationHandle, recordHandoff, error) {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	now, err := o.current()
	if err != nil {
		return nil, recordHandoff{}, err
	}
	if err := o.canWrite(w); err != nil {
		return nil, recordHandoff{}, err
	}
	if o.draining {
		return nil, recordHandoff{}, errClosed
	}
	op := req.register
	if req.service != o.service || op.role != o.role {
		return nil, recordHandoff{}, errTrust
	}
	if op.kind != opRegister || op.opTuple != (opTuple{}) {
		return nil, recordHandoff{}, errOperation
	}
	if req.permit == nil || req.permit.owner != o ||
		req != req.permit.original {
		return nil, recordHandoff{}, errTrust
	}
	if req.peerOrder != (invitation.Attempt{}) &&
		(op.use != useOnce || o.results == nil || c.binding.authority == nil) {
		return nil, recordHandoff{}, errTrust
	}
	if req.offer != nil && (op.use != useOnce || o.role != roleListen) ||
		req.inviter != (inviter{}) && (op.use != useOnce || o.role != roleDial ||
			!req.inviter.consistent()) {
		return nil, recordHandoff{}, errTrust
	}
	if err := o.checkOrder(&req, now); err != nil {
		return nil, recordHandoff{}, err
	}
	if req.pair == nil && (o.full() || o.role == roleDial && o.ids.create > 0) {
		return nil, recordHandoff{}, errLimit
	}
	req.permit.original = intent{}
	op.opTuple, err = o.ids.createTuple()
	if err != nil {
		return nil, recordHandoff{}, err
	}
	r, err := c.registration(
		c.clock.Now(), op, o.policy, req.link, req.discovery,
	)
	if err != nil {
		return nil, recordHandoff{}, err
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
		r.sent, r.wait = at, at.Add(matchWait)
		return r.check(at)
	})
	if err != nil {
		r.stop()
		return nil, recordHandoff{}, err
	}
	h := &registrationHandle{
		pair:      req.pair,
		peerOrder: req.peerOrder,
		done:      make(chan struct{}), settled: make(chan error, 1), create: op.create,
	}
	if h.pair != nil {
		h.pair.handle, h.pair.permit = h, nil
	}
	if o.results != nil {
		h.report = &matchReport{
			book: o.results, self: h, changed: make(chan struct{}),
			published: c.binding.authority == nil,
		}
	}
	r.report = h.report
	r.offer = req.offer
	t := &task{handle: h, change: newMutation(r, o.loss), inviter: req.inviter}
	t.watch = o.active.PushBack(t)
	o.live[op.create] = t
	o.signal()
	return h, packet, nil
}

// The caller is released immediately. Only an idle, live lease can
// start a withdrawal. Cancellation never waits for its outcome.
func (o *clientOwner) cancel(h *registrationHandle) error {
	c := o.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := o.check(); err != nil {
		return err
	}
	if h == nil || o.results != nil && (!o.tracks(h) || !h.report.published) {
		return errAssociation
	}
	if o.abandon(h) {
		h.report.canceled = true
		return nil
	}
	t := o.live[h.create]
	if t == nil || t.handle != h || t.change.closing {
		return errAssociation
	}
	return o.cancelTask(t)
}

// Shutdown also withdraws an unpublished but acknowledged request.
func (o *clientOwner) cancelTask(t *task) error {
	return o.cancelTaskAt(t, o.c.clock.Now())
}

func (o *clientOwner) cancelTaskAt(t *task, now time.Time) error {
	h := t.handle
	h.pair.release()
	t.change.reg.unshare()
	if h.report != nil {
		h.report.canceled = true
	}
	h.finish(context.Canceled)
	h.notify()
	if !t.change.cancel(now) {
		o.finish(t, now, errUncertain, true)
		return errUncertain
	}
	o.signal()
	return nil
}

func (o *clientOwner) finish(
	t *task, now time.Time, cause error, remember bool,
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
