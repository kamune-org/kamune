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
type BrokerPreference struct {
	brokerSecret
	choice *brokerPreference
}

type brokerPreference struct {
	brokerSecret
	owner   *ledgerOwner
	store   *profileStore
	epoch   *pairEpoch
	current serviceRevision
	target  serviceTarget
}

// Only use an already associated endpoint. Use alone could attach a
// different endpoint to an existing pin. Check the independent address
// constraint too. Selection consumes no pending setup capacity.
func (p Ledger) SelectBrokerDial(
	ctx context.Context, brokers Brokers, pin peerpin.Revision,
	selected BrokerTarget,
) (BrokerPreference, error) {
	if selected.Role != Dial {
		return BrokerPreference{}, ErrServiceTrust
	}
	return p.SelectPairedBroker(ctx, brokers, pin, selected)
}

func (p Ledger) SelectPairedBroker(
	ctx context.Context, brokers Brokers, pin peerpin.Revision,
	selected BrokerTarget,
) (BrokerPreference, error) {
	if !selected.Automatic {
		return BrokerPreference{}, ErrServiceTrust
	}
	target, err := selected.target()
	if err != nil {
		return BrokerPreference{}, err
	}
	return p.selectBroker(ctx, brokers, pin, target, nil)
}

// The authenticated endpoint, including its post-adoption revision.
// No channel, service credential or registration survives in this value.
type BrokerOrigin struct {
	brokerSecret
	current serviceRevision
	target  serviceTarget
}

func (a BrokerAuthority) Origin() BrokerOrigin {
	if a.active == nil {
		return BrokerOrigin{}
	}
	return BrokerOrigin{
		current: a.active.current, target: a.active.target,
	}
}

func (p Ledger) SelectBrokerResume(
	ctx context.Context, brokers Brokers, pin peerpin.Revision,
	origin BrokerOrigin, listen bool,
) (BrokerPreference, error) {
	target := origin.target
	target.automatic = true
	target.operation = roleDial
	if listen {
		target.operation = roleListen
	}
	return p.selectBroker(ctx, brokers, pin, target, &origin.current)
}

func (p Ledger) selectBroker(
	ctx context.Context, brokers Brokers, pin peerpin.Revision,
	target serviceTarget, prior *serviceRevision,
) (BrokerPreference, error) {
	var zero BrokerPreference
	if p.ledgerOwner == nil || brokers.store == nil ||
		p.store == nil || brokers.store.storeContext != p.store {
		return zero, ErrGrant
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
	var choice *brokerPreference
	err = p.Read(&pin, func(l *peerstate.Ledger) error {
		s := p.store
		view, err := s.services.Snapshot(target.ref, target.address.Key())
		if err != nil {
			return err
		}
		if !view.Associated() || view.Number() == 0 ||
			!want.matches(view.Identity()) ||
			prior != nil && (prior.scope != s.scope || prior.Snapshot != view) {
			return ErrServiceTrust
		}
		w, err := s.pairEpoch(ctx, pin, l.Peers[pin.Identity])
		if err != nil {
			return err
		}
		choice = &brokerPreference{
			owner: p.ledgerOwner, store: brokers.store, target: target, epoch: w,
			current: serviceRevision{scope: s.scope, Snapshot: view},
		}
		return nil
	})
	if err != nil {
		return zero, err
	}
	if err := peerpin.CheckContext(ctx); err != nil {
		return zero, err
	}
	return BrokerPreference{choice: choice}, nil
}

// Only the peer-side search observes the original public selection.
// Never use this snapshot as proof that it is still authorized.
func (p BrokerPreference) Selection() (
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
type BrokerTrial struct {
	brokerSecret
	trial *brokerTrial
}

type brokerTrial struct {
	brokerSecret
	choice *brokerPreference
	setup  *serviceTicket
	limit  *brokerTrialLimit
	used   atomic.Bool
}

type brokerTrialLimit struct {
	brokerSecret
	end           time.Time
	caller, epoch <-chan struct{}
}

func (l *brokerTrialLimit) check() error {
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

func (c *brokerPreference) check(
	p Ledger, pin peerpin.Revision, r *peerstate.Relationship,
) error {
	if c.owner != p.ledgerOwner || c.epoch.pin != pin ||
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
func (p Ledger) BeginBrokerTrial(
	ctx context.Context, pin peerpin.Revision, pref BrokerPreference,
) (BrokerTrial, BrokerSetup, error) {
	var zero BrokerTrial
	var none BrokerSetup
	start := time.Now()
	c := pref.choice
	end, ok := ctx.Deadline()
	if !ok || end.IsZero() || ctx.Done() == nil || c == nil ||
		c.owner != p.ledgerOwner || pin != c.epoch.pin {
		return zero, none, ErrGrant
	}
	limit := &brokerTrialLimit{
		end: end, caller: ctx.Done(), epoch: c.epoch.done,
	}
	if err := limit.check(); err != nil {
		return zero, none, err
	}
	var t *serviceTicket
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
			return ErrServiceTrust
		}
		pinned := expectation{pin: c.current.Identity()}
		if err := plan.want.add(pinned); err != nil {
			return err
		}
		plan.action = servicepin.Use
		t, err = s.issue(ctx, plan, handshake, start)
		return err
	})
	if err != nil {
		return zero, none, err
	}
	setup := BrokerSetup{
		store: c.store, ticket: t, trial: limit,
	}
	if err := limit.check(); err != nil {
		setup.Cancel()
		return zero, none, err
	}
	q := &brokerTrial{choice: c, setup: t, limit: limit}
	return BrokerTrial{trial: q}, setup, nil
}

// Consume once, including on failure. A channel with identical public
// values from a different trial or selection is still inadmissible.
// The setup wire context ended at Ready. The search caller remains live.
func (p Ledger) BindBrokerTrial(
	ctx context.Context, pin peerpin.Revision, pref BrokerPreference,
	trial BrokerTrial, a BrokerAuthority, ch BrokerChannel,
	id [32]byte,
) (BrokerPair, error) {
	var zero BrokerPair
	q, c, b := trial.trial, pref.choice, a.active
	if q == nil || !q.used.CompareAndSwap(false, true) ||
		c == nil || q.choice != c || c.owner != p.ledgerOwner ||
		c.epoch.pin != pin || b == nil || !b.trial || b.setup != q.setup ||
		b.gate != &p.store.trust.gate || b.target != c.target ||
		b.current != c.current || ch.Identity != c.current.Identity() ||
		ch.Role != b.channel.Role || b.previous != nil {
		return zero, ErrGrant
	}
	if end, ok := ctx.Deadline(); !ok || end != q.limit.end ||
		ctx.Done() != q.limit.caller {
		return zero, ErrGrant
	}
	if err := q.limit.check(); err != nil {
		return zero, err
	}
	pair := BrokerPair{epoch: c.epoch, limit: q.limit, authority: a}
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
			return ErrServiceTrust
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
