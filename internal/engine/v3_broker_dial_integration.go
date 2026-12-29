//go:build kamune_v3_integration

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
type V3TestBrokerPreference struct {
	testBrokerSecret
	choice *testBrokerPreference
}

type testBrokerPreference struct {
	testBrokerSecret
	owner   *testLedgerOwner
	store   *v3Store
	epoch   *v3PairEpoch
	current v3ServiceRevision
	target  v3ServiceTarget
}

// Only use an already associated endpoint. Use alone could attach a
// different endpoint to an existing pin. Check the independent address
// constraint too. Selection consumes no pending setup capacity.
func (p V3TestLedger) SelectBrokerDial(
	ctx context.Context, brokers V3TestBrokers, pin peerpin.Revision,
	selected V3TestBrokerTarget,
) (V3TestBrokerPreference, error) {
	if selected.Role != V3TestDial {
		return V3TestBrokerPreference{}, ErrV3ServiceTrust
	}
	return p.SelectPairedBroker(ctx, brokers, pin, selected)
}

func (p V3TestLedger) SelectPairedBroker(
	ctx context.Context, brokers V3TestBrokers, pin peerpin.Revision,
	selected V3TestBrokerTarget,
) (V3TestBrokerPreference, error) {
	if !selected.Automatic {
		return V3TestBrokerPreference{}, ErrV3ServiceTrust
	}
	target, err := selected.target()
	if err != nil {
		return V3TestBrokerPreference{}, err
	}
	return p.selectBroker(ctx, brokers, pin, target, nil)
}

// The authenticated endpoint, including its post-adoption revision.
// No channel, service credential or registration survives in this value.
type V3TestBrokerOrigin struct {
	testBrokerSecret
	current v3ServiceRevision
	target  v3ServiceTarget
}

func (a V3TestBrokerAuthority) Origin() V3TestBrokerOrigin {
	if a.active == nil {
		return V3TestBrokerOrigin{}
	}
	return V3TestBrokerOrigin{
		current: a.active.current, target: a.active.target,
	}
}

func (p V3TestLedger) SelectBrokerResume(
	ctx context.Context, brokers V3TestBrokers, pin peerpin.Revision,
	origin V3TestBrokerOrigin, listen bool,
) (V3TestBrokerPreference, error) {
	target := origin.target
	target.automatic = true
	target.operation = v3Dial
	if listen {
		target.operation = v3Listen
	}
	return p.selectBroker(ctx, brokers, pin, target, &origin.current)
}

func (p V3TestLedger) selectBroker(
	ctx context.Context, brokers V3TestBrokers, pin peerpin.Revision,
	target v3ServiceTarget, prior *v3ServiceRevision,
) (V3TestBrokerPreference, error) {
	var zero V3TestBrokerPreference
	if p.testLedgerOwner == nil || brokers.store == nil ||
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
	var choice *testBrokerPreference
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
		choice = &testBrokerPreference{
			owner: p.testLedgerOwner, store: brokers.store, target: target, epoch: w,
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
	return V3TestBrokerPreference{choice: choice}, nil
}

// Only the peer-side search observes the original public selection.
// Never use this snapshot as proof that it is still authorized.
func (p V3TestBrokerPreference) Selection() (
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
type V3TestBrokerTrial struct {
	testBrokerSecret
	trial *testBrokerTrial
}

type testBrokerTrial struct {
	testBrokerSecret
	choice *testBrokerPreference
	setup  *v3Ticket
	limit  *testBrokerTrialLimit
	used   atomic.Bool
}

type testBrokerTrialLimit struct {
	testBrokerSecret
	end           time.Time
	caller, epoch <-chan struct{}
}

func (l *testBrokerTrialLimit) check() error {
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

func (c *testBrokerPreference) check(
	p V3TestLedger, pin peerpin.Revision, r *peerstate.Relationship,
) error {
	if c.owner != p.testLedgerOwner || c.epoch.pin != pin ||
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
func (p V3TestLedger) BeginBrokerTrial(
	ctx context.Context, pin peerpin.Revision, pref V3TestBrokerPreference,
) (V3TestBrokerTrial, V3TestBrokerSetup, error) {
	var zero V3TestBrokerTrial
	var none V3TestBrokerSetup
	start := time.Now()
	c := pref.choice
	end, ok := ctx.Deadline()
	if !ok || end.IsZero() || ctx.Done() == nil || c == nil ||
		c.owner != p.testLedgerOwner || pin != c.epoch.pin {
		return zero, none, ErrV3Grant
	}
	limit := &testBrokerTrialLimit{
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
	setup := V3TestBrokerSetup{
		store: c.store, ticket: t, trial: limit,
	}
	if err := limit.check(); err != nil {
		setup.Cancel()
		return zero, none, err
	}
	q := &testBrokerTrial{choice: c, setup: t, limit: limit}
	return V3TestBrokerTrial{trial: q}, setup, nil
}

// Consume once, including on failure. A channel with identical public
// values from a different trial or selection is still inadmissible.
// The setup wire context ended at Ready. The search caller remains live.
func (p V3TestLedger) BindBrokerTrial(
	ctx context.Context, pin peerpin.Revision, pref V3TestBrokerPreference,
	trial V3TestBrokerTrial, a V3TestBrokerAuthority, ch V3TestBrokerChannel,
	id [32]byte,
) (V3TestBrokerPair, error) {
	var zero V3TestBrokerPair
	q, c, b := trial.trial, pref.choice, a.active
	if q == nil || !q.used.CompareAndSwap(false, true) ||
		c == nil || q.choice != c || c.owner != p.testLedgerOwner ||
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
	pair := V3TestBrokerPair{epoch: c.epoch, limit: q.limit, authority: a}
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
