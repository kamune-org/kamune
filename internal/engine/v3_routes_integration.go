//go:build kamune_v3_integration

package engine

import (
	"slices"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
)

type V3TestEndpoint struct {
	Address           serviceaddr.Address
	Installation      servicepin.Installation
	AllowPrivatePeers bool
}

// Entirely local, scoped to one open store. A snapshot can constrain
// setup, never grant authority to register or resume.
type V3TestRendezvous struct {
	testBrokerSecret
	Pin      peerpin.Revision
	service  servicepin.Snapshot
	before   peerstate.PairRevision
	Endpoint V3TestEndpoint
}

func (r V3TestRendezvous) matches(
	e *v3PairEpoch, v v3ServiceRevision, t v3ServiceTarget,
) bool {
	return e != nil && r.Pin == e.pin && r.before == e.before &&
		v.scope == r.Pin.Scope && v.Snapshot == r.service &&
		t.address == r.Endpoint.Address && t.ref == r.Endpoint.Installation
}

func (r V3TestRendezvous) Relay(s V3TestRelaySelection) bool {
	return r.matches(s.epoch, s.current, s.target)
}

func (r V3TestRendezvous) Broker(s V3TestBrokerPreference) bool {
	c := s.choice
	return c != nil && r.matches(c.epoch, c.current, c.target)
}

// A nil update reads the saved route. A zero endpoint removes it,
// even if the pair or the installation is no longer current.
func (p V3TestLedger) Rendezvous(
	role serviceaddr.Role, update *V3TestEndpoint,
) (V3TestRendezvous, error) {
	var zero V3TestRendezvous
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.claimed || s.closed || s.app < 2 || s.app > 3 ||
		role != serviceaddr.Relay && role != serviceaddr.Broker {
		return zero, ErrV3Client
	}
	table, err := s.pinTableLocked()
	if err != nil {
		return zero, err
	}
	if err := s.checkLedger(table, s.ledger); err != nil {
		return zero, err
	}
	key := v3RouteKey{Contact: p.contact, App: s.app, Role: role}
	d := s.client
	idx := slices.IndexFunc(d.Routes, func(r v3RoutePreference) bool {
		return r.Key == key
	})
	var endpoint V3TestEndpoint
	switch {
	case update == nil:
		if idx < 0 {
			return zero, nil
		}
		r := d.Routes[idx]
		addr, err := serviceaddr.Parse(r.Address, role, serviceaddr.Manual)
		if err != nil {
			return zero, ErrV3Client
		}
		endpoint = V3TestEndpoint{addr, r.Installation, r.AllowPrivatePeers}
	case *update == (V3TestEndpoint{}):
		if idx < 0 {
			return zero, nil
		}
		d.Routes = slices.Delete(slices.Clone(d.Routes), idx, idx+1)
		return zero, s.saveClient(d)
	default:
		endpoint = *update
	}
	i, ok := table.find(p.contact)
	if !ok {
		return zero, peerpin.ErrChanged
	}
	pin := peerpin.Revision{Scope: s.scope, Contact: p.contact,
		Number: table[i].number, Identity: table[i].identity}
	pair := s.ledger.Peers[pin.Identity]
	if pair == nil || !pair.Automatic(pair.PairRevision) {
		return zero, peerstate.ErrEligibility
	}
	t := v3ServiceTarget{role: role, operation: v3Dial, automatic: true,
		ref: endpoint.Installation, address: endpoint.Address}
	want, err := t.expectations()
	if err != nil || endpoint.AllowPrivatePeers && role != serviceaddr.Broker {
		return zero, ErrV3ServiceTrust
	}
	v, err := s.services.Snapshot(t.ref, t.address.Key())
	if err != nil || !v.Associated() || v.Number() == 0 ||
		!want.matches(v.Identity()) {
		return zero, ErrV3ServiceTrust
	}
	r := v3RoutePreference{Key: key, Address: t.address.String(),
		Installation: t.ref, Peer: pin.Number, Service: v.Number(),
		Pair: pair.Number, Authority: pair.Authority,
		AllowPrivatePeers: endpoint.AllowPrivatePeers}
	if update == nil {
		if d.Routes[idx] != r {
			return zero, peerstate.ErrStale
		}
	} else {
		d.Routes = slices.Clone(d.Routes)
		if idx < 0 {
			d.Routes = append(d.Routes, r)
		} else {
			d.Routes[idx] = r
		}
		if err := s.saveClient(d); err != nil {
			return zero, err
		}
	}
	return V3TestRendezvous{Pin: pin, Endpoint: endpoint,
		before: pair.PairRevision, service: v}, nil
}
