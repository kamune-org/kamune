//go:build kamune_v3_integration

package peer

import (
	"context"
	"sync/atomic"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// A local choice made before dialing, listening or contacting a service.
// No approval travels with this snapshot. Reopening, changing the pin or
// changing the pair makes it stale, including during invitation review.
type V3TestPairCheck struct {
	routingSecret
	selection V3TestRevocation
	mode      requestMode
	side      role
}

func (a *V3TestApplication) SelectPairCheck(
	ctx context.Context, id attest.PublicIdentity, listen, recheck bool,
) (V3TestPairCheck, error) {
	r, err := a.SelectRevocation(ctx, id)
	if err != nil {
		return V3TestPairCheck{}, err
	}
	q := V3TestPairCheck{selection: r, mode: wantRecovery, side: dialer}
	if listen {
		q.side = listener
	}
	if recheck {
		if !r.Paired() {
			return V3TestPairCheck{}, ErrPairState
		}
		q.mode = wantNew
	}
	return q, nil
}

type checkChoice struct {
	approve func(context.Context) error
	check   V3TestPairCheck
	used    atomic.Bool
}

// Only the arranged TCP opener and the one-time invitation order
// constructor consume this view. A reusable route never inherits it.
func (a *V3TestApplication) ForPairCheck(
	q V3TestPairCheck, approve func(context.Context) error,
) (*V3TestApplication, error) {
	if q.selection.owner != a.relay.peers.owner || approve == nil {
		return nil, ErrPairState
	}
	view := *a
	b := *a.relay
	b.choice = &checkChoice{check: q, approve: approve}
	view.relay = &b
	return &view, nil
}

func (c *checkChoice) bind(x *setup) error {
	if c == nil {
		return nil
	}
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	r := c.check.selection
	if !c.used.CompareAndSwap(false, true) || r.owner != o ||
		r.pin != x.pin || x.pin.Number == 0 || c.check.side != x.side ||
		x.paired != nil || x.plan.Requested != "" {
		return ErrPairStale
	}
	if err := x.live(); err != nil {
		return err
	}
	if err := o.read(x.pin, func(l *peerstate.Ledger) error {
		if revision(l, x.pin.Identity) != r.before {
			return ErrPairStale
		}
		return nil
	}); err != nil {
		return err
	}
	x.explicit = &explicitCheck{before: r.before, mode: c.check.mode,
		approve: func(ctx context.Context, peer comparison, k approvalKind) error {
			if peer.candidate != r.pin.Identity || peer.contact != r.pin.Contact ||
				peer.local != r.before.Local || peer.side != c.check.side ||
				(k == approveRecovery) != (c.check.mode == wantRecovery) {
				return ErrVerification
			}
			return c.approve(ctx)
		}}
	return nil
}

func (x *setup) checkOptions() directOptions {
	if q := x.explicit; q != nil {
		return directOptions{recovery: q.mode == wantRecovery,
			recheck: q.mode == wantNew, approve: q.approve}
	}
	return directOptions{}
}
