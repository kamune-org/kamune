//go:build !kamune_v3_profile || kamune_v3_integration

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
type pinRoutePath struct {
	redacted
	paths    *pinPaths
	seat     *pinStandingSeat
	endpoint *socketEndpoint
	grant    <-chan struct{}
	watch    peer.V3BrokerRouteWatch
	order    peer.V3BrokerPathOrder
	slot     peer.V3BrokerPairSlot
	path     peer.V3BrokerPairPath
	claimed  atomic.Bool
}

func (r *pinRoutePath) superseded() <-chan struct{} {
	return r.slot.Superseded()
}

func (r *pinRoutePath) retire() {
	r.slot.Retire()
	r.releaseSingle()
}

func pinSide(side byte) peer.V3BrokerRole {
	switch side {
	case roleListen:
		return peer.V3BrokerListen
	case roleDial:
		return peer.V3BrokerDial
	}
	return 0
}

func (r *pinRoutePath) reserve(
	o *clientOwner, w *brokerWriter, create uint64, at time.Time,
) (time.Time, error) {
	if w == nil || w.endpoint != r.endpoint || o.results == nil ||
		o.role == roleListen != (r.paths != nil) {
		return time.Time{}, errAssociation
	}
	var l peer.V3BrokerListener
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
	slot, err := r.order.Reserve(
		l, pinSide(o.role), o.service, o.c.id, create, check,
	)
	r.order = peer.V3BrokerPathOrder{}
	if err != nil {
		return time.Time{}, err
	}
	r.slot = slot
	return slot.Registered(), nil
}

// No invitation, implicit expectation or new deadline can accompany
// a reusable delivery. The local order supplies every peer constraint.
func pairedNotice(channel wireID, op operation) peer.V3BrokerMatch {
	return peer.V3BrokerMatch{
		Channel: channel, Role: pinSide(op.role), Create: op.create,
		Reference: op.ref.value, Match: op.match.value, Instance: op.instance.value,
	}
}

func (r *pinRoutePath) accept(
	o *clientOwner, op operation, checked, cutoff time.Time,
) (time.Time, error) {
	if op.expiry != 0 || op.kind != opMatched || op.role != o.role {
		return time.Time{}, errAssociation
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
	m := pairedNotice(c.id, op)
	path, err := r.slot.Match(m, op.peer, checked, cutoff)
	if err != nil {
		return time.Time{}, err
	}
	r.path = path
	return path.Accepted(), nil
}
