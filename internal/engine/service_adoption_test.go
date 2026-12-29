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

func testProven(t testing.TB, ctx context.Context, s *profileStore, goal serviceTarget, id attest.PublicIdentity, replace bool) *serviceTicket {
	t.Helper()
	a := require.New(t)
	var ticket *serviceTicket
	var err error
	if replace {
		q, ask := s.askReplacement(ctx, goal, id)
		a.NoError(ask)
		ticket, err = s.approveService(q, id)
	} else {
		ticket, err = s.startService(ctx, goal, provision{expectation{pin: id}})
	}
	a.NoError(err)
	_, err = s.proveService(ticket, serviceProof{ticket, id, goal.role})
	a.NoError(err)
	return ticket
}

func testRelease(t testing.TB, ctx context.Context, s *profileStore, goal serviceTarget, id attest.PublicIdentity, replace bool) servicePermit {
	t.Helper()
	ticket := testProven(t, ctx, s, goal, id, replace)
	a := require.New(t)
	if goal.role == serviceaddr.Broker {
		permit, err := s.confirmBroker(ticket)
		a.NoError(err)
		return permit
	}
	permit, tokenScope, err := s.registerRelay(ticket, relayOrder{freshFor: ticket})
	a.NoError(err)
	want, err := id.RelayServiceID()
	a.NoError(err)
	a.Equal(want, tokenScope)
	return permit
}

func testReady() brokerReady {
	return brokerReady{channel: [16]byte{1}, age: time.Hour, idle: 2 * time.Minute}
}

func testGrant(t testing.TB, s *profileStore, goal serviceTarget, id attest.PublicIdentity) *serviceGrant {
	t.Helper()
	permit := testRelease(t, t.Context(), s, goal, id, false)
	var g *serviceGrant
	var err error
	if goal.role == serviceaddr.Broker {
		g, err = s.adoptBroker(permit, testReady())
	} else {
		g, err = s.adoptRelay(permit, serviceRegistered{at: time.Now()})
	}
	require.New(t).NoError(err)
	requestDone(t, permit.setup, true)
	return g
}

func grantDone(t testing.TB, g *serviceGrant, want bool) {
	t.Helper()
	select {
	case <-g.done:
		require.New(t).True(want)
	default:
		require.New(t).False(want)
	}
}

func testAuthorization(t testing.TB, s *profileStore, g *serviceGrant, goal serviceTarget) authorization {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.New(t).NoError(s.checkGrant(t.Context(), g, goal))
	return *s.trust.live[g]
}

func TestTrustBrokerAdoption(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	id := syntheticPeer(t, 51)
	goal := testTarget(t, serviceaddr.Broker)
	q := discover(t, t.Context(), s, goal, id)
	permit, err := s.confirmBroker(q.ticket)
	a.ErrorIs(err, ErrRequest)
	a.Zero(permit)
	ticket, err := s.approveService(q, id)
	a.NoError(err)
	_, err = s.confirmBroker(ticket)
	a.ErrorIs(err, ErrRequest)
	_, err = s.proveService(ticket, serviceProof{ticket, id, goal.role})
	a.NoError(err)
	_, scope, err := s.registerRelay(ticket, relayOrder{})
	a.ErrorIs(err, ErrRequest)
	a.Zero(scope)
	g, err := s.adoptBroker(servicePermit{setup: ticket}, testReady())
	a.ErrorIs(err, ErrRequest)
	a.Nil(g)
	permit, err = s.confirmBroker(ticket)
	a.NoError(err)
	a.Equal(ticket, permit.setup)
	_, err = s.confirmBroker(ticket)
	a.ErrorIs(err, ErrRequest)
	_, err = s.adoptRelay(permit, serviceRegistered{at: time.Now()})
	a.ErrorIs(err, ErrRequest)
	bad := permit
	bad.mark = new(releaseMarker)
	_, err = s.adoptBroker(bad, testReady())
	a.ErrorIs(err, ErrRequest)
	bad = permit
	bad.at = bad.at.Add(time.Second)
	_, err = s.adoptBroker(bad, testReady())
	a.ErrorIs(err, ErrRequest)
	a.NoError(s.checkRelease(t.Context(), permit, goal.role))
	a.Zero(serviceRead(t, s, goal.ref, goal.address.Key()).Number())
	scope, err = s.brokerServiceID(t.Context(), nil, goal)
	a.ErrorIs(err, ErrGrant)
	a.Zero(scope)

	g, err = s.adoptBroker(permit, testReady())
	a.NoError(err)
	requestDone(t, ticket, true)
	a.ErrorIs(s.checkRelease(t.Context(), permit, goal.role), ErrRequest)
	_, err = s.adoptBroker(permit, testReady())
	a.ErrorIs(err, ErrRequest)
	active := testAuthorization(t, s, g, goal)
	a.Equal(permit, active.permit)
	a.Equal(testReady(), active.ready)
	a.Equal(id, active.current.Identity())
	a.EqualValues(1, active.current.Number())
	a.Equal(active.current, serviceRead(t, s, goal.ref, goal.address.Key()))
	copied := *g
	for _, wrong := range []*serviceGrant{nil, &copied, {done: g.done}} {
		scope, err = s.brokerServiceID(t.Context(), wrong, goal)
		a.ErrorIs(err, ErrGrant)
		a.Zero(scope)
		s.dropGrant(wrong)
	}
	for _, edit := range []func(*serviceTarget){
		func(v *serviceTarget) { v.operation = roleDial },
		func(v *serviceTarget) { v.ref[0]++ },
		func(v *serviceTarget) { v.role = serviceaddr.Relay },
		func(v *serviceTarget) { v.automatic = true },
		func(v *serviceTarget) { *v = constrain(t, *v, fingerprint(t, id)) },
	} {
		wrong := goal
		edit(&wrong)
		scope, err = s.brokerServiceID(t.Context(), g, wrong)
		a.ErrorIs(err, ErrGrant)
		a.Zero(scope)
	}
	other := memoryServices(t)
	_ = testGrant(t, other, goal, id)
	scope, err = other.brokerServiceID(t.Context(), g, goal)
	a.ErrorIs(err, ErrGrant)
	a.Zero(scope)
	alias := *s
	want, err := id.BrokerServiceID()
	a.NoError(err)
	scope, err = alias.brokerServiceID(t.Context(), g, goal)
	a.NoError(err)
	a.Equal(want, scope)
	alias.dropGrant(g)
	s.dropGrant(g)
	grantDone(t, g, true)
	scope, err = s.brokerServiceID(t.Context(), g, goal)
	a.ErrorIs(err, ErrGrant)
	a.Zero(scope)
}

func TestTrustRoleReplacement(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	relay, broker := testTarget(t, serviceaddr.Relay), testTarget(t, serviceaddr.Broker)
	old, fresh := syntheticPeer(t, 73), syntheticPeer(t, 74)
	first := testGrant(t, s, relay, old)
	original := testAuthorization(t, s, first, relay)
	// No new broker proof or endpoint association follows from relay trust.
	_, err := s.brokerServiceID(t.Context(), first, broker)
	a.ErrorIs(err, ErrGrant)
	a.False(serviceRead(t, s, broker.ref, broker.address.Key()).Associated())
	reuse := testProven(t, t.Context(), s, relay, old, false)
	wait, _, err := s.registerRelay(reuse, relayOrder{})
	a.NoError(err)
	// Only the just-approved fresh route may register on replacement.
	for _, order := range []relayOrder{{}, {freshFor: reuse}, {freshFor: original.permit.setup}} {
		ticket := testProven(t, t.Context(), s, relay, fresh, true)
		permit, id, err := s.registerRelay(ticket, order)
		a.ErrorIs(err, ErrServiceTrust)
		a.Zero(id)
		a.Zero(permit)
		requestDone(t, ticket, true)
	}
	attach := testRelease(t, t.Context(), s, broker, old, false)
	racing := testRelease(t, t.Context(), s, broker, fresh, true)
	second, err := s.adoptBroker(attach, testReady())
	a.NoError(err)
	requestDone(t, racing.setup, true)
	_, err = s.adoptBroker(racing, testReady())
	a.ErrorIs(err, ErrRequest)
	a.Equal(original.current, testAuthorization(t, s, first, relay).current)
	a.NoError(s.checkRelease(t.Context(), wait, relay.role))

	unrelated := broker
	unrelated.ref[0]++
	unrelated.address, err = serviceaddr.Parse("udp://other:7000", serviceaddr.Broker, serviceaddr.Manual)
	a.NoError(err)
	third := testGrant(t, s, unrelated, syntheticPeer(t, 75))
	next := testRelease(t, t.Context(), s, relay, fresh, true)
	loser := testRelease(t, t.Context(), s, broker, fresh, true)
	grantDone(t, first, false)
	grantDone(t, second, false)
	now := time.Now()
	registered := serviceRegistered{at: now, offer: invitation.Acceptance{
		Instance: [16]byte{4}, Until: now.Add(10 * time.Second), Expiry: uint64(now.Unix() + 10),
	}}
	winner, err := s.adoptRelay(next, registered)
	a.NoError(err)
	active := testAuthorization(t, s, winner, relay)
	a.Equal(next, active.permit)
	a.Equal(registered, active.registered)
	a.EqualValues(2, active.current.Number())
	a.Equal(fresh, active.current.Identity())
	a.Equal(active.current, serviceRead(t, s, relay.ref, relay.address.Key()))
	v := serviceRead(t, s, broker.ref, broker.address.Key())
	a.Equal(fresh, v.Identity())
	a.True(v.Associated())
	for _, g := range []*serviceGrant{first, second} {
		grantDone(t, g, true)
	}
	for _, p := range []servicePermit{next, loser, wait} {
		requestDone(t, p.setup, true)
	}
	_, err = s.adoptBroker(loser, testReady())
	a.ErrorIs(err, ErrRequest)
	_, err = s.adoptRelay(wait, registered)
	a.ErrorIs(err, ErrRequest)
	for _, g := range []*serviceGrant{second, winner} {
		id, err := s.brokerServiceID(t.Context(), g, broker)
		a.ErrorIs(err, ErrGrant)
		a.Zero(id)
	}
	testAuthorization(t, s, third, unrelated)
	// Ordinary authentication of the other role needs the new pin.
	_, err = s.startService(t.Context(), broker, provision{expectation{pin: old}})
	a.ErrorIs(err, ErrServiceTrust)
	fourth := testGrant(t, s, broker, fresh)
	s.dropGrant(second)
	testAuthorization(t, s, fourth, broker)
	// Low-level mutation must enforce the same retirement.
	serviceEdit(t, s, v, servicepin.Replace, old)
	grantDone(t, winner, true)
	grantDone(t, fourth, true)
	grantDone(t, third, false)
	a.NoError(s.Close())
	grantDone(t, third, true)
}
