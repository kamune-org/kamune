package engine

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func provenV3(t testing.TB, ctx context.Context, s *v3Store, goal v3ServiceTarget, id attest.PublicIdentity, replace bool) *v3Ticket {
	t.Helper()
	a := require.New(t)
	var ticket *v3Ticket
	var err error
	if replace {
		q, ask := s.askReplacement(ctx, goal, id)
		a.NoError(ask)
		ticket, err = s.approveService(q, id)
	} else {
		ticket, err = s.startService(ctx, goal, v3Provision{v3Expectation{pin: id}})
	}
	a.NoError(err)
	_, err = s.proveService(ticket, v3Proof{ticket, id, goal.role})
	a.NoError(err)
	return ticket
}

func releaseV3(t testing.TB, ctx context.Context, s *v3Store, goal v3ServiceTarget, id attest.PublicIdentity, replace bool) v3Permit {
	t.Helper()
	ticket := provenV3(t, ctx, s, goal, id, replace)
	a := require.New(t)
	if goal.role == serviceaddr.Broker {
		permit, err := s.confirmBroker(ticket)
		a.NoError(err)
		return permit
	}
	permit, tokenScope, err := s.registerRelay(ticket, v3RelayOrder{freshFor: ticket})
	a.NoError(err)
	want, err := id.RelayServiceID()
	a.NoError(err)
	a.Equal(want, tokenScope)
	return permit
}

func readyV3() v3BrokerReady {
	return v3BrokerReady{channel: [16]byte{1}, age: time.Hour, idle: 2 * time.Minute}
}

func grantV3(t testing.TB, s *v3Store, goal v3ServiceTarget, id attest.PublicIdentity) *v3Grant {
	t.Helper()
	permit := releaseV3(t, t.Context(), s, goal, id, false)
	var g *v3Grant
	var err error
	if goal.role == serviceaddr.Broker {
		g, err = s.adoptBroker(permit, readyV3())
	} else {
		g, err = s.adoptRelay(permit, v3Registered{at: time.Now()})
	}
	require.New(t).NoError(err)
	requestDoneV3(t, permit.setup, true)
	return g
}

func grantDoneV3(t testing.TB, g *v3Grant, want bool) {
	t.Helper()
	select {
	case <-g.done:
		require.New(t).True(want)
	default:
		require.New(t).False(want)
	}
}

func activeV3(t testing.TB, s *v3Store, g *v3Grant, goal v3ServiceTarget) v3Authorization {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.New(t).NoError(s.checkGrant(t.Context(), g, goal))
	return *s.trust.live[g]
}

func TestV3TrustBrokerAdoption(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	id := syntheticV3Peer(t, 51)
	goal := targetV3(t, serviceaddr.Broker)
	q := discoverV3(t, t.Context(), s, goal, id)
	permit, err := s.confirmBroker(q.ticket)
	a.ErrorIs(err, ErrV3Request)
	a.Zero(permit)
	ticket, err := s.approveService(q, id)
	a.NoError(err)
	_, err = s.confirmBroker(ticket)
	a.ErrorIs(err, ErrV3Request)
	_, err = s.proveService(ticket, v3Proof{ticket, id, goal.role})
	a.NoError(err)
	_, scope, err := s.registerRelay(ticket, v3RelayOrder{})
	a.ErrorIs(err, ErrV3Request)
	a.Zero(scope)
	g, err := s.adoptBroker(v3Permit{setup: ticket}, readyV3())
	a.ErrorIs(err, ErrV3Request)
	a.Nil(g)
	permit, err = s.confirmBroker(ticket)
	a.NoError(err)
	a.Equal(ticket, permit.setup)
	_, err = s.confirmBroker(ticket)
	a.ErrorIs(err, ErrV3Request)
	_, err = s.adoptRelay(permit, v3Registered{at: time.Now()})
	a.ErrorIs(err, ErrV3Request)
	bad := permit
	bad.mark = new(v3Release)
	_, err = s.adoptBroker(bad, readyV3())
	a.ErrorIs(err, ErrV3Request)
	bad = permit
	bad.at = bad.at.Add(time.Second)
	_, err = s.adoptBroker(bad, readyV3())
	a.ErrorIs(err, ErrV3Request)
	a.NoError(s.checkRelease(t.Context(), permit, goal.role))
	a.Zero(serviceReadV3(t, s, goal.ref, goal.address.Key()).Number())
	scope, err = s.brokerServiceID(t.Context(), nil, goal)
	a.ErrorIs(err, ErrV3Grant)
	a.Zero(scope)

	g, err = s.adoptBroker(permit, readyV3())
	a.NoError(err)
	requestDoneV3(t, ticket, true)
	a.ErrorIs(s.checkRelease(t.Context(), permit, goal.role), ErrV3Request)
	_, err = s.adoptBroker(permit, readyV3())
	a.ErrorIs(err, ErrV3Request)
	active := activeV3(t, s, g, goal)
	a.Equal(permit, active.permit)
	a.Equal(readyV3(), active.ready)
	a.Equal(id, active.current.Identity())
	a.EqualValues(1, active.current.Number())
	a.Equal(active.current, serviceReadV3(t, s, goal.ref, goal.address.Key()))
	copied := *g
	for _, wrong := range []*v3Grant{nil, &copied, {done: g.done}} {
		scope, err = s.brokerServiceID(t.Context(), wrong, goal)
		a.ErrorIs(err, ErrV3Grant)
		a.Zero(scope)
		s.dropGrant(wrong)
	}
	for _, edit := range []func(*v3ServiceTarget){
		func(v *v3ServiceTarget) { v.operation = v3Dial },
		func(v *v3ServiceTarget) { v.ref[0]++ },
		func(v *v3ServiceTarget) { v.role = serviceaddr.Relay },
		func(v *v3ServiceTarget) { v.automatic = true },
		func(v *v3ServiceTarget) { *v = constrainV3(t, *v, fingerprintV3(t, id)) },
	} {
		wrong := goal
		edit(&wrong)
		scope, err = s.brokerServiceID(t.Context(), g, wrong)
		a.ErrorIs(err, ErrV3Grant)
		a.Zero(scope)
	}
	other := memoryServicesV3(t)
	_ = grantV3(t, other, goal, id)
	scope, err = other.brokerServiceID(t.Context(), g, goal)
	a.ErrorIs(err, ErrV3Grant)
	a.Zero(scope)
	alias := *s
	want, err := id.BrokerServiceID()
	a.NoError(err)
	scope, err = alias.brokerServiceID(t.Context(), g, goal)
	a.NoError(err)
	a.Equal(want, scope)
	alias.dropGrant(g)
	s.dropGrant(g)
	grantDoneV3(t, g, true)
	scope, err = s.brokerServiceID(t.Context(), g, goal)
	a.ErrorIs(err, ErrV3Grant)
	a.Zero(scope)
}

func TestV3TrustRoleReplacement(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	relay, broker := targetV3(t, serviceaddr.Relay), targetV3(t, serviceaddr.Broker)
	old, fresh := syntheticV3Peer(t, 73), syntheticV3Peer(t, 74)
	first := grantV3(t, s, relay, old)
	original := activeV3(t, s, first, relay)
	// No new broker proof or endpoint association follows from relay trust.
	_, err := s.brokerServiceID(t.Context(), first, broker)
	a.ErrorIs(err, ErrV3Grant)
	a.False(serviceReadV3(t, s, broker.ref, broker.address.Key()).Associated())
	reuse := provenV3(t, t.Context(), s, relay, old, false)
	wait, _, err := s.registerRelay(reuse, v3RelayOrder{})
	a.NoError(err)
	// Only the just-approved fresh route may register on replacement.
	for _, order := range []v3RelayOrder{{}, {freshFor: reuse}, {freshFor: original.permit.setup}} {
		ticket := provenV3(t, t.Context(), s, relay, fresh, true)
		permit, id, err := s.registerRelay(ticket, order)
		a.ErrorIs(err, ErrV3ServiceTrust)
		a.Zero(id)
		a.Zero(permit)
		requestDoneV3(t, ticket, true)
	}
	attach := releaseV3(t, t.Context(), s, broker, old, false)
	racing := releaseV3(t, t.Context(), s, broker, fresh, true)
	second, err := s.adoptBroker(attach, readyV3())
	a.NoError(err)
	requestDoneV3(t, racing.setup, true)
	_, err = s.adoptBroker(racing, readyV3())
	a.ErrorIs(err, ErrV3Request)
	a.Equal(original.current, activeV3(t, s, first, relay).current)
	a.NoError(s.checkRelease(t.Context(), wait, relay.role))

	unrelated := broker
	unrelated.ref[0]++
	unrelated.address, err = serviceaddr.Parse("udp://other:7000", serviceaddr.Broker, serviceaddr.Manual)
	a.NoError(err)
	third := grantV3(t, s, unrelated, syntheticV3Peer(t, 75))
	next := releaseV3(t, t.Context(), s, relay, fresh, true)
	loser := releaseV3(t, t.Context(), s, broker, fresh, true)
	grantDoneV3(t, first, false)
	grantDoneV3(t, second, false)
	now := time.Now()
	registered := v3Registered{at: now, offer: invitation.Acceptance{
		Instance: [16]byte{4}, Until: now.Add(10 * time.Second), Expiry: uint64(now.Unix() + 10),
	}}
	winner, err := s.adoptRelay(next, registered)
	a.NoError(err)
	active := activeV3(t, s, winner, relay)
	a.Equal(next, active.permit)
	a.Equal(registered, active.registered)
	a.EqualValues(2, active.current.Number())
	a.Equal(fresh, active.current.Identity())
	a.Equal(active.current, serviceReadV3(t, s, relay.ref, relay.address.Key()))
	v := serviceReadV3(t, s, broker.ref, broker.address.Key())
	a.Equal(fresh, v.Identity())
	a.True(v.Associated())
	for _, g := range []*v3Grant{first, second} {
		grantDoneV3(t, g, true)
	}
	for _, p := range []v3Permit{next, loser, wait} {
		requestDoneV3(t, p.setup, true)
	}
	_, err = s.adoptBroker(loser, readyV3())
	a.ErrorIs(err, ErrV3Request)
	_, err = s.adoptRelay(wait, registered)
	a.ErrorIs(err, ErrV3Request)
	for _, g := range []*v3Grant{second, winner} {
		id, err := s.brokerServiceID(t.Context(), g, broker)
		a.ErrorIs(err, ErrV3Grant)
		a.Zero(id)
	}
	activeV3(t, s, third, unrelated)
	// Ordinary authentication of the other role needs the new pin.
	_, err = s.startService(t.Context(), broker, v3Provision{v3Expectation{pin: old}})
	a.ErrorIs(err, ErrV3ServiceTrust)
	fourth := grantV3(t, s, broker, fresh)
	s.dropGrant(second)
	activeV3(t, s, fourth, broker)
	// Low-level mutation must enforce the same retirement.
	serviceEditV3(t, s, v, servicepin.Replace, old)
	grantDoneV3(t, winner, true)
	grantDoneV3(t, fourth, true)
	grantDoneV3(t, third, false)
	a.NoError(s.Close())
	grantDoneV3(t, third, true)
}
