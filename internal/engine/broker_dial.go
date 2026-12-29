//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// A local selection before setup, with no registration rights. Never
// carry the peer, preference or any session history into signaling.
type V3BrokerPreference struct {
	v3BrokerSecret
	choice *v3BrokerPreference
}

type v3BrokerPreference struct {
	v3BrokerSecret
	owner   *ledgerOwnerV3
	store   *v3Store
	epoch   *v3PairEpoch
	current v3ServiceRevision
	target  v3ServiceTarget
}

// Only use an already associated endpoint. Use alone could attach a
// different endpoint to an existing pin. Check the independent address
// constraint too. Selection consumes no pending setup capacity.
func (p V3Ledger) SelectBrokerDial(
	ctx context.Context, brokers V3Brokers, pin peerpin.Revision,
	selected V3BrokerTarget,
) (V3BrokerPreference, error) {
	if selected.Role != V3Dial {
		return V3BrokerPreference{}, ErrV3ServiceTrust
	}
	return p.SelectPairedBroker(ctx, brokers, pin, selected)
}

func (p V3Ledger) SelectPairedBroker(
	ctx context.Context, brokers V3Brokers, pin peerpin.Revision,
	selected V3BrokerTarget,
) (V3BrokerPreference, error) {
	if !selected.Automatic {
		return V3BrokerPreference{}, ErrV3ServiceTrust
	}
	target, err := selected.target()
	if err != nil {
		return V3BrokerPreference{}, err
	}
	return p.selectBroker(ctx, brokers, pin, target, nil)
}

// The authenticated endpoint, including its post-adoption revision.
// No channel, service credential or registration survives in this value.
type V3BrokerOrigin struct {
	v3BrokerSecret
	current v3ServiceRevision
	target  v3ServiceTarget
}

func (a V3BrokerAuthority) Origin() V3BrokerOrigin {
	if a.active == nil {
		return V3BrokerOrigin{}
	}
	return V3BrokerOrigin{
		current: a.active.current, target: a.active.target,
	}
}

func (p V3Ledger) SelectBrokerResume(
	ctx context.Context, brokers V3Brokers, pin peerpin.Revision,
	origin V3BrokerOrigin, listen bool,
) (V3BrokerPreference, error) {
	target := origin.target
	target.automatic = true
	target.operation = v3Dial
	if listen {
		target.operation = v3Listen
	}
	return p.selectBroker(ctx, brokers, pin, target, &origin.current)
}

func (p V3Ledger) selectBroker(
	ctx context.Context, brokers V3Brokers, pin peerpin.Revision,
	target v3ServiceTarget, prior *v3ServiceRevision,
) (V3BrokerPreference, error) {
	var zero V3BrokerPreference
	if p.ledgerOwnerV3 == nil || brokers.store == nil ||
		p.store == nil || brokers.store.v3Context != p.store {
		return zero, ErrV3Grant
	}
	if pin.Contact != p.contact || pin.Number == 0 {
		return zero, peerpin.ErrChanged
	}
	want, err := target.expectations()
	if err != nil {
		return zero, err
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return zero, err
	}
	var choice *v3BrokerPreference
	err = p.Read(&pin, func(l *peerstate.Ledger) error {
		s := p.store
		view, err := s.services.Snapshot(target.ref, target.address.Key())
		if err != nil {
			return err
		}
		if !view.Associated() || view.Number() == 0 ||
			!want.matches(view.Identity()) ||
			prior != nil && (prior.scope != s.scope || prior.Snapshot != view) {
			return ErrV3ServiceTrust
		}
		w, err := s.pairEpoch(ctx, pin, l.Peers[pin.Identity])
		if err != nil {
			return err
		}
		choice = &v3BrokerPreference{
			owner: p.ledgerOwnerV3, store: brokers.store, target: target, epoch: w,
			current: v3ServiceRevision{scope: s.scope, Snapshot: view},
		}
		return nil
	})
	if err != nil {
		return zero, err
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return zero, err
	}
	return V3BrokerPreference{choice: choice}, nil
}

// Only the peer-side search observes the original public selection.
// Never use this snapshot as proof that it is still authorized.
func (p V3BrokerPreference) Selection() (
	attest.PublicIdentity, peerstate.PairRevision, <-chan struct{},
) {
	c := p.choice
	if c == nil {
		return attest.PublicIdentity{}, peerstate.PairRevision{}, nil
	}
	return c.current.Identity(), c.epoch.before, c.epoch.done
}

// One use of the original preference. Only the peer sees this handle.
// The service setup carries the deadline and irreversible signals.
type V3BrokerTrial struct {
	v3BrokerSecret
	trial *v3BrokerTrial
}

type v3BrokerTrial struct {
	v3BrokerSecret
	choice *v3BrokerPreference
	setup  *v3Ticket
	limit  *v3BrokerTrialLimit
	used   atomic.Bool
}

type v3BrokerTrialLimit struct {
	v3BrokerSecret
	end           time.Time
	caller, epoch <-chan struct{}
}

func (l *v3BrokerTrialLimit) check() error {
	if l == nil {
		return nil
	}
	if !time.Now().Before(l.end) {
		return context.DeadlineExceeded
	}
	select {
	case <-l.caller:
		return context.Canceled
	case <-l.epoch:
		return peerstate.ErrStale
	default:
		return nil
	}
}

func (c *v3BrokerPreference) check(
	p V3Ledger, pin peerpin.Revision, r *peerstate.Relationship,
) error {
	if c.owner != p.ledgerOwnerV3 || c.epoch.pin != pin ||
		pin.Contact != p.contact || c.epoch != p.store.pairUse[p.contact] ||
		servicePathLost(c.epoch.done) ||
		r == nil || !r.Automatic(c.epoch.before) {
		return peerstate.ErrStale
	}
	return nil
}

// Called only after claiming a specific search ticket and outgoing
// reservation. Charge store waits against both the original discovery
// cutoff supplied by the peer and the independent wire setup budget.
func (p V3Ledger) BeginBrokerTrial(
	ctx context.Context, pin peerpin.Revision, pref V3BrokerPreference,
) (V3BrokerTrial, V3BrokerSetup, error) {
	var zero V3BrokerTrial
	var none V3BrokerSetup
	start := time.Now()
	c := pref.choice
	end, ok := ctx.Deadline()
	if !ok || end.IsZero() || ctx.Done() == nil || c == nil ||
		c.owner != p.ledgerOwnerV3 || pin != c.epoch.pin {
		return zero, none, ErrV3Grant
	}
	limit := &v3BrokerTrialLimit{
		end: end, caller: ctx.Done(), epoch: c.epoch.done,
	}
	if err := limit.check(); err != nil {
		return zero, none, err
	}
	var t *v3Ticket
	err := p.Read(&pin, func(l *peerstate.Ledger) error {
		if err := c.check(p, pin, l.Peers[pin.Identity]); err != nil {
			return err
		}
		s := p.store
		plan, err := s.planService(ctx, c.target)
		if err != nil {
			return err
		}
		if plan.before != c.current {
			return ErrV3ServiceTrust
		}
		pinned := v3Expectation{pin: c.current.Identity()}
		if err := plan.want.add(pinned); err != nil {
			return err
		}
		plan.action = servicepin.Use
		t, err = s.issue(ctx, plan, v3Handshake, start)
		return err
	})
	if err != nil {
		return zero, none, err
	}
	setup := V3BrokerSetup{
		store: c.store, ticket: t, trial: limit,
	}
	if err := limit.check(); err != nil {
		setup.Cancel()
		return zero, none, err
	}
	q := &v3BrokerTrial{choice: c, setup: t, limit: limit}
	return V3BrokerTrial{trial: q}, setup, nil
}

// Consume once, including on failure. A channel with identical public
// values from a different trial or selection is still inadmissible.
// The setup wire context ended at Ready. The search caller remains live.
func (p V3Ledger) BindBrokerTrial(
	ctx context.Context, pin peerpin.Revision, pref V3BrokerPreference,
	trial V3BrokerTrial, a V3BrokerAuthority, ch V3BrokerChannel,
	id [32]byte,
) (V3BrokerPair, error) {
	var zero V3BrokerPair
	q, c, b := trial.trial, pref.choice, a.active
	if q == nil || !q.used.CompareAndSwap(false, true) ||
		c == nil || q.choice != c || c.owner != p.ledgerOwnerV3 ||
		c.epoch.pin != pin || b == nil || !b.trial || b.setup != q.setup ||
		b.gate != &p.store.trust.gate || b.target != c.target ||
		b.current != c.current || ch.Identity != c.current.Identity() ||
		ch.Role != b.channel.Role || b.previous != nil {
		return zero, ErrV3Grant
	}
	if end, ok := ctx.Deadline(); !ok || end != q.limit.end ||
		ctx.Done() != q.limit.caller {
		return zero, ErrV3Grant
	}
	if err := q.limit.check(); err != nil {
		return zero, err
	}
	pair := V3BrokerPair{epoch: c.epoch, limit: q.limit, authority: a}
	if _, err := pair.Decide(a, ch, id); err != nil {
		return zero, err
	}
	err := p.Read(&pin, func(l *peerstate.Ledger) error {
		if err := c.check(p, pin, l.Peers[pin.Identity]); err != nil {
			return err
		}
		view, err := p.store.services.Snapshot(c.target.ref, c.target.address.Key())
		if err != nil {
			return err
		}
		if view != c.current.Snapshot {
			return ErrV3ServiceTrust
		}
		return q.limit.check()
	})
	if err != nil {
		return zero, err
	}
	if _, err := pair.Decide(a, ch, id); err != nil {
		return zero, err
	}
	return pair, nil
}
