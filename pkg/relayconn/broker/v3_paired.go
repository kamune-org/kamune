package broker

import (
	"time"

	"github.com/kamune-org/kamune/internal/invitation"
)

// Only the tagged peer adapter supplies this immutable observation of
// local loss. Neither method may enter the store or a caller callback.
type v3RouteWatch interface {
	CheckAt(time.Time) error
	Deadline() time.Time
}

// Only the tagged adapter can supply a binding. Reserve the original
// owner at Register handoff and decide succession during delivery.
// These transitions hold the channel lock and may take the path lock.
// They must never enter a store, peer authority or network operation.
type v3RoutePath interface {
	reserve(*v3ClientOwner, *v3BrokerWriter, uint64, time.Time) (time.Time, error)
	accept(*v3ClientOwner, v3Operation, time.Time, time.Time) (time.Time, error)
	superseded() <-chan struct{}
	retire()
}

// One protected reusable operation. The handle retains a spent marker
// after release to keep it out of the raw and invitation paths. Guard
// all transitions with the channel lock, including early replies.
type v3RouteGuard struct {
	v3Redacted
	watch     v3RouteWatch
	path      v3RoutePath
	authority v3ClientAuthority
	permit    *v3Permit
	handle    *v3Handle
	stop      chan struct{}
}

func (g *v3RouteGuard) release() {
	if g != nil && g.watch != nil {
		close(g.stop)
		if g.path != nil {
			g.path.retire()
			g.path = nil
		}
		g.watch, g.authority, g.handle, g.permit = nil, nil, nil, nil
	}
}

// The service decision belongs to the channel. Losing just one route
// must leave that channel available for the original withdrawal.
func (g *v3RouteGuard) check(o *v3ClientOwner, at time.Time) error {
	if g == nil {
		return nil
	}
	if g.watch == nil || g.path == nil || g.stop == nil || g.authority == nil ||
		o.c.binding == nil || o.c.binding.authority != g.authority {
		return errV3Trust
	}
	select {
	case <-g.path.superseded():
		return errV3Association
	default:
		return g.watch.CheckAt(at)
	}
}

func (o *v3ClientOwner) checkOrder(req *v3Intent, now time.Time) error {
	g := req.pair
	protected := o.results != nil && o.c.binding.authority != nil
	if g == nil {
		if protected && req.register.use == v3Reuse {
			return errV3Trust
		}
		return nil
	}
	if !protected || !o.running || req.register.use != v3Reuse ||
		req.peerOrder != (invitation.Attempt{}) || req.offer != nil ||
		req.inviter != (v3Inviter{}) || req.link != (invitation.Window{}) ||
		!req.discovery.IsZero() || g.handle != nil || g.permit == nil ||
		g.permit != req.permit {
		return errV3Trust
	}
	if err := g.check(o, now); err != nil {
		return err
	}
	return o.routeCapacity()
}

// Synchronous checks cover a pending notification even if the watcher
// has not run yet. Closing is an ordered cleanup on the original lease.
func (o *v3ClientOwner) lostRoute(t *v3Task, now time.Time) bool {
	if t.change.closing || t.handle.pair.check(o, now) == nil {
		return false
	}
	_ = o.cancelTaskAt(t, now)
	return true
}

// A result may outlive its original registration. Conversely a reply
// can precede publication. Keep the guard until both decisions are made.
func (o *v3ClientOwner) releaseSettled(h *v3Handle) {
	if h.pair != nil && h.report.published && h.report.end.complete {
		if _, ok := o.results.waiting[h]; !ok {
			h.pair.release()
		}
	}
}

// Remaining capacity for a reusable Register and a possible immediate
// Matched. Counters charge plaintext. Either final record retires this
// owner before handoff or delivery. A fresh response cannot occupy an
// earlier gap in the receive window. No reservation of wire numbers.
func (o *v3ClientOwner) routeCapacity() error {
	if o.full() || o.role == v3Dial && o.ids.create != 0 {
		return errV3Limit
	}
	ids := o.ids
	if _, err := ids.createTuple(); err != nil {
		return err
	}
	return o.c.exchangeCapacity(v3Register)
}

// An in-flight mutation needs room for its own exact body and for a
// possible concurrent match. Do not consume the last sequence just to
// discover that no response can be accepted.
func (c *v3Channel) exchangeCapacity(kind byte) error {
	send := v3Prefix + 16
	if kind == v3Register {
		send = v3Prefix + 34
	}
	const receive = v3Prefix + 45
	tx, rx, l := c.tx, c.rx, c.limits
	if !tx.fits(send, l) || tx.count(send, l) ||
		!rx.fits(receive, l) || rx.count(receive, l) ||
		c.window.top >= l.records {
		return errV3Exhausted
	}
	window, ok := c.window.admit(c.window.top+1, l.records)
	if !ok || window.full(l.records) {
		return errV3Exhausted
	}
	return nil
}
