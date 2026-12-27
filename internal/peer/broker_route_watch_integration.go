//go:build kamune_v3_integration

package peer

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/peerstate"
)

// An observation of irreversible local loss only. The broker driver
// must separately verify the original service activation at the same
// instant. Keep no peer, store, service, context or signing reference.
type V3TestBrokerRouteWatch struct {
	routingSecret
	owner, pair, disabled, canceled <-chan struct{}
	end                             time.Time
}

func (q *brokerRouteOrder) watch() V3TestBrokerRouteWatch {
	if q == nil || q.choice == nil {
		return V3TestBrokerRouteWatch{}
	}
	c := q.choice
	return V3TestBrokerRouteWatch{
		owner: c.ownerDone, pair: c.pair.Done(), disabled: c.disabled,
		canceled: q.canceled, end: q.end,
	}
}

// Observe lets an explicitly selected listener wait between orders.
// Reject a foreign peer owner before preparing any routing credential.
// This observation cannot authorize a registration or a peer setup.
func (o V3TestBrokerRouteOrder) Observe(
	b V3TestBrokerPeers,
) (V3TestBrokerRouteWatch, error) {
	var zero V3TestBrokerRouteWatch
	q := o.order
	if q == nil || q.choice == nil || b.peers == nil ||
		q.choice.peers != b.peers || q.spent.Load() {
		return zero, ErrAssociation
	}
	at, err := q.choice.pair.Current()
	if err != nil {
		return zero, err
	}
	w := q.watch()
	if err := w.CheckAt(at); err != nil {
		return zero, err
	}
	return w, nil
}

func (r V3TestBrokerRouteLife) Watch() V3TestBrokerRouteWatch {
	return r.order.watch()
}

func (w V3TestBrokerRouteWatch) Deadline() time.Time {
	return w.end
}

// Use the service's decision instant, even if a timer has not run.
func (w V3TestBrokerRouteWatch) CheckAt(at time.Time) error {
	if w.owner == nil || w.pair == nil || w.disabled == nil ||
		w.canceled == nil || w.end.IsZero() || at.IsZero() {
		return ErrRouting
	}
	if !at.Before(w.end) {
		return context.DeadlineExceeded
	}
	select {
	case <-w.canceled:
		return context.Canceled
	case <-w.owner:
		return ErrOwnerUnavailable
	case <-w.disabled:
		return ErrRouting
	case <-w.pair:
		return peerstate.ErrStale
	default:
		return nil
	}
}

// Wake blocked work even under silence. A false result means the
// broker already released the operation. Decisions still use CheckAt.
func (w V3TestBrokerRouteWatch) Wait(stop <-chan struct{}) bool {
	return w.WaitForDispatch(stop, nil)
}

// Wake a waiting installer or dialer without transferring the channel
// lock. Supersession no longer applies after insertion.
func (w V3TestBrokerRouteWatch) WaitForDispatch(
	stop, superseded <-chan struct{},
) bool {
	if w.CheckAt(time.Now()) != nil {
		return true
	}
	timer := time.NewTimer(time.Until(w.end))
	defer timer.Stop()
	select {
	case <-stop:
		return false
	case <-superseded:
	case <-w.canceled:
	case <-w.owner:
	case <-w.disabled:
	case <-w.pair:
	case <-timer.C:
	}
	return true
}
