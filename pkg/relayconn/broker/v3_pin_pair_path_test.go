//go:build kamune_v3_integration

package broker

import (
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/udppath"
)

// All operations are local, under the protected channel's lock. Never
// retain the RID, credentials or a reference to the peer or ledger.
// Ownership moves from the handle to one launch at take.
type pinRoutePathV3 struct {
	v3Redacted
	paths    *pinPathsV3
	seat     *pinStandingSeatV3
	endpoint *v3Endpoint
	grant    <-chan struct{}
	watch    peer.V3TestBrokerRouteWatch
	order    peer.V3TestBrokerPathOrder
	slot     peer.V3TestBrokerPairSlot
	path     peer.V3TestBrokerPairPath
	claimed  atomic.Bool
}

func (r *pinRoutePathV3) superseded() <-chan struct{} {
	return r.slot.Superseded()
}

func (r *pinRoutePathV3) retire() {
	r.slot.Retire()
	r.releaseSingle()
}

func pinSideV3(side byte) peer.V3TestBrokerRole {
	switch side {
	case v3Listen:
		return peer.V3TestBrokerListen
	case v3Dial:
		return peer.V3TestBrokerDial
	}
	return 0
}

func (r *pinRoutePathV3) reserve(
	o *v3ClientOwner, w *v3BrokerWriter, create uint64, at time.Time,
) (time.Time, error) {
	if w == nil || w.endpoint != r.endpoint || o.results == nil ||
		o.role == v3Listen != (r.paths != nil) {
		return time.Time{}, errV3Association
	}
	var l peer.V3TestBrokerListener
	if r.paths != nil {
		l = r.paths.listener
	}
	check := udppath.BrokerDecision{
		Checked: at, Cutoff: w.until,
		Lifetime: udppath.BrokerLifetime{
			Channel: o.results.ended, Grant: r.grant, Endpoint: r.endpoint.stop,
			Canceled: w.ctx.Done(),
		},
	}
	slot, err := r.order.Reserve(l, pinSideV3(o.role), o.service, o.c.id, create, check)
	r.order = peer.V3TestBrokerPathOrder{}
	if err != nil {
		return time.Time{}, err
	}
	r.slot = slot
	return slot.Registered(), nil
}

// No invitation, implicit expectation or new deadline can accompany
// a reusable delivery. The local order supplies every peer constraint.
func pairedNoticeV3(channel v3ID, op v3Operation) peer.V3TestBrokerMatch {
	return peer.V3TestBrokerMatch{
		Channel: channel, Role: pinSideV3(op.role), Create: op.create,
		Reference: op.ref.value, Match: op.match.value, Instance: op.instance.value,
	}
}

func (r *pinRoutePathV3) accept(
	o *v3ClientOwner, op v3Operation, checked, cutoff time.Time,
) (time.Time, error) {
	if op.expiry != 0 || op.kind != v3Matched || op.role != o.role {
		return time.Time{}, errV3Association
	}
	c := o.c
	for _, end := range []time.Time{
		c.start.Add(time.Duration(c.limits.age) * time.Second),
		c.active.Add(time.Duration(c.limits.idle) * time.Second),
	} {
		if end.Before(cutoff) {
			cutoff = end
		}
	}
	m := pairedNoticeV3(c.id, op)
	path, err := r.slot.Match(m, op.peer, checked, cutoff)
	if err != nil {
		return time.Time{}, err
	}
	r.path = path
	return path.Accepted(), nil
}
