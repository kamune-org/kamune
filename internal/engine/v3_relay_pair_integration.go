//go:build kamune_v3_integration

package engine

import (
	"context"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Retain the adopted revision, never a live grant. An interrupted
// chat may reverse direction, but cannot change relay or open scope.
type V3TestRelayOrigin struct{ revision *v3ServiceRevision }

func (x V3TestRelaySetup) Origin() V3TestRelayOrigin {
	s := x.setup
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.origin
}

func (a V3TestRelaySelection) Matches(o V3TestRelayOrigin) bool {
	return o.revision != nil && a.current == *o.revision
}

// Only an adopted relay origin can be advertised. An imported link,
// broker pin, foreign store or stale association confers no authority.
func (o V3TestRelayOrigin) address(
	ctx context.Context, store *v3Store, ref servicepin.Installation,
	id attest.PublicIdentity,
) (serviceaddr.Address, error) {
	var zero serviceaddr.Address
	r := o.revision
	if r == nil || !r.Associated() || r.Installation() != ref ||
		r.Identity() != id || r.Number() == 0 {
		return zero, ErrV3ServiceTrust
	}
	now, err := store.servicePin(ctx, ref, r.Key())
	if err != nil {
		return zero, err
	}
	if now != *r {
		return zero, ErrV3ServiceTrust
	}
	return serviceaddr.Parse(
		r.Key().String(), serviceaddr.Relay, serviceaddr.Manual,
	)
}

// One locally enabled direction on an already associated endpoint.
// Neither the pin nor the contact can be refreshed by a retry. No
// token, session ID, pairing root or registration grant is retained.
type V3TestRelaySelection struct {
	store   *v3Store
	epoch   *v3PairEpoch
	current v3ServiceRevision
	target  v3ServiceTarget
}

func (p V3TestLedger) SelectRelay(
	ctx context.Context, b V3TestRelays, pin peerpin.Revision,
	selected V3TestRelayTarget,
) (V3TestRelaySelection, error) {
	var zero V3TestRelaySelection
	if p.testLedgerOwner == nil || b.store == nil || !selected.Automatic ||
		p.store != b.store.v3Context ||
		pin.Number == 0 || pin.Contact != p.contact {
		return zero, ErrV3Grant
	}
	t, err := selected.target()
	if err != nil {
		return zero, err
	}
	want, err := t.expectations()
	if err != nil {
		return zero, err
	}
	var out V3TestRelaySelection
	err = p.Read(&pin, func(l *peerstate.Ledger) error {
		s := p.store
		v, err := s.services.Snapshot(t.ref, t.address.Key())
		if err != nil {
			return err
		}
		if !v.Associated() || v.Number() == 0 || !want.matches(v.Identity()) {
			return ErrV3ServiceTrust
		}
		e, err := s.pairEpoch(ctx, pin, l.Peers[pin.Identity])
		if err != nil {
			return err
		}
		out = V3TestRelaySelection{
			store: b.store, target: t, epoch: e,
			current: v3ServiceRevision{scope: s.scope, Snapshot: v},
		}
		return nil
	})
	if err != nil {
		return zero, err
	}
	return out, nil
}

func (a V3TestRelaySelection) Selection() (
	attest.PublicIdentity, peerstate.PairRevision, <-chan struct{},
) {
	if a.epoch == nil {
		return attest.PublicIdentity{}, peerstate.PairRevision{}, nil
	}
	return a.current.Identity(), a.epoch.before, a.epoch.done
}

// Check the exact revision under the same lock as ticket issuance.
// A replacement followed by restoration of the old identity still
// requires a new selection. Automatic registration cannot enroll.
func (a V3TestRelaySelection) Begin(
	ctx context.Context, mode relaywire.Mode,
) (V3TestRelaySetup, error) {
	var zero V3TestRelaySetup
	start := time.Now()
	s := a.store
	matches := mode == relaywire.Create && a.target.operation == v3Listen ||
		mode == relaywire.Join && a.target.operation == v3Dial
	if s == nil || a.epoch == nil || !matches {
		return zero, ErrV3Grant
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	plan, err := s.planService(ctx, a.target)
	if err != nil {
		return zero, err
	}
	if a.epoch != s.pairUse[a.epoch.pin.Contact] || servicePathLost(a.epoch.done) {
		return zero, peerstate.ErrStale
	}
	if plan.before != a.current {
		return zero, ErrV3ServiceTrust
	}
	plan.want.pin = a.current.Identity()
	plan.action = servicepin.Use
	t, err := s.issue(ctx, plan, v3Handshake, start)
	if err != nil {
		return zero, err
	}
	return V3TestRelaySetup{&testRelaySetup{
		store: s, ticket: t, epoch: a.epoch.done,
	}}, nil
}
