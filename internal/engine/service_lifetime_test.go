package engine

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/invitation"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func TestTrustConcurrentAdoption(t *testing.T) {
	for _, replace := range []bool{false, true} {
		s := memoryServices(t)
		a := require.New(t)
		relay, broker := testTarget(t, serviceaddr.Relay), testTarget(t, serviceaddr.Broker)
		broker.operation = roleDial
		alias := *s
		var old *serviceGrant
		if replace {
			old = testGrant(t, s, relay, syntheticPeer(t, 1))
		}
		left, right := syntheticPeer(t, 2), syntheticPeer(t, 3)
		r := testRelease(t, t.Context(), s, relay, left, replace)
		b := testRelease(t, t.Context(), &alias, broker, right, replace)
		type result struct {
			goal serviceTarget
			id   attest.PublicIdentity
			g    *serviceGrant
			err  error
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		go func() {
			<-start
			g, err := s.adoptRelay(r, serviceRegistered{at: time.Now()})
			results <- result{relay, left, g, err}
		}()
		go func() {
			<-start
			g, err := alias.adoptBroker(b, testReady())
			results <- result{broker, right, g, err}
		}()
		close(start)
		winner, loser := <-results, <-results
		if winner.err != nil {
			winner, loser = loser, winner
		}
		a.NoError(winner.err)
		a.ErrorIs(loser.err, ErrRequest)
		a.Nil(loser.g)
		requestDone(t, r.setup, true)
		requestDone(t, b.setup, true)
		active := testAuthorization(t, s, winner.g, winner.goal)
		a.Equal(winner.id, active.current.Identity())
		a.Equal(active.current, serviceRead(t, s, winner.goal.ref, winner.goal.address.Key()))
		other := serviceRead(t, s, loser.goal.ref, loser.goal.address.Key())
		a.Equal(winner.id, other.Identity())
		a.Equal(replace && loser.goal.role == serviceaddr.Relay, other.Associated())
		if replace {
			grantDone(t, old, true)
			a.EqualValues(2, active.current.Number())
		} else {
			a.EqualValues(1, active.current.Number())
		}
		a.NoError(alias.Close())
		grantDone(t, winner.g, true)
	}
}

func TestTrustAdoptionFailures(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	id := syntheticPeer(t, 28)
	relay, broker := testTarget(t, serviceaddr.Relay), testTarget(t, serviceaddr.Broker)
	for _, edit := range []func(*brokerReady){
		func(r *brokerReady) { r.channel = [16]byte{} },
		func(r *brokerReady) { r.age = 0 },
		func(r *brokerReady) { r.idle = -1 },
	} {
		permit := testRelease(t, t.Context(), s, broker, id, false)
		ready := testReady()
		edit(&ready)
		g, err := s.adoptBroker(permit, ready)
		a.ErrorIs(err, ErrServiceTrust)
		a.Nil(g)
		requestDone(t, permit.setup, true)
	}
	for _, edit := range []func(*serviceRegistered){
		func(r *serviceRegistered) { r.at = time.Time{} },
		func(r *serviceRegistered) { r.at = time.Now().Add(time.Hour) },
		func(r *serviceRegistered) { r.offer.Instance = [16]byte{} },
		func(r *serviceRegistered) { r.offer.Until = time.Time{} },
		func(r *serviceRegistered) { r.offer.Expiry = 0 },
	} {
		permit := testRelease(t, t.Context(), s, relay, id, false)
		now := time.Now()
		registered := serviceRegistered{at: now, offer: invitation.Acceptance{
			Instance: [16]byte{5}, Until: now.Add(time.Second), Expiry: uint64(now.Unix() + 2),
		}}
		edit(&registered)
		g, err := s.adoptRelay(permit, registered)
		a.ErrorIs(err, ErrServiceTrust)
		a.Nil(g)
		requestDone(t, permit.setup, true)
	}
	ctx, cancel := context.WithCancel(t.Context())
	permit := testRelease(t, t.Context(), s, broker, id, false)
	cancel()
	a.ErrorIs(s.checkRelease(ctx, permit, broker.role), context.Canceled)
	requestDone(t, permit.setup, true)
	permit = testRelease(t, t.Context(), s, relay, id, false)
	s.cancelRequest(permit.setup) // refused, dropped or otherwise interrupted
	g, err := s.adoptRelay(permit, serviceRegistered{at: time.Now()})
	a.ErrorIs(err, ErrRequest)
	a.Nil(g)
	a.Zero(serviceRead(t, s, broker.ref, broker.address.Key()).Number())
	a.Zero(serviceRead(t, s, relay.ref, relay.address.Key()).Number())
	current := testGrant(t, s, broker, id)
	wait := testRelease(t, t.Context(), s, relay, id, false)
	s.key.Close()
	scope, err := s.brokerServiceID(t.Context(), current, broker)
	a.ErrorIs(err, ErrClosed)
	a.Zero(scope)
	grantDone(t, current, true)
	requestDone(t, wait.setup, true)
}

func TestTrustOriginalClocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := memoryServices(t)
		a := require.New(t)
		id := syntheticPeer(t, 20)
		relay, broker := testTarget(t, serviceaddr.Relay), testTarget(t, serviceaddr.Broker)
		r := testRelease(t, t.Context(), s, relay, id, false)
		now := time.Now()
		registered := serviceRegistered{at: now, offer: invitation.Acceptance{
			Until: now.Add(time.Second), Instance: [16]byte{1}, Expiry: uint64(now.Unix() + 1),
		}}
		time.Sleep(time.Second)
		g, err := s.adoptRelay(r, registered)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Nil(g)
		ready := testReady()
		ready.idle = 2 * time.Second
		b := testRelease(t, t.Context(), s, broker, id, false)
		time.Sleep(time.Second)
		a.NoError(s.checkRelease(t.Context(), b, broker.role))
		time.Sleep(time.Second)
		g, err = s.adoptBroker(b, ready)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Nil(g)
		a.Zero(serviceRead(t, s, broker.ref, broker.address.Key()).Number())
		ticket := testProven(t, t.Context(), s, broker, id, false)
		time.Sleep(9 * time.Second)
		b, err = s.confirmBroker(ticket)
		a.NoError(err)
		time.Sleep(time.Second)
		synctest.Wait()
		_, err = s.adoptBroker(b, ready)
		a.ErrorIs(err, ErrRequest)
		a.Zero(serviceRead(t, s, broker.ref, broker.address.Key()).Number())

		// A successful handoff detaches the setup context. A late
		// Ready or retry can never refresh the channel age.
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		b = testRelease(t, ctx, s, broker, id, false)
		time.Sleep(time.Second)
		a.NoError(s.checkRelease(t.Context(), b, broker.role))
		ready = testReady()
		ready.age = 15 * time.Second
		g, err = s.adoptBroker(b, ready)
		a.NoError(err)
		cancel()
		time.Sleep(14*time.Second - 1)
		synctest.Wait()
		a.Equal(b, testAuthorization(t, s, g, broker).permit)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		grantDone(t, g, true)
		_, err = s.brokerServiceID(t.Context(), g, broker)
		a.ErrorIs(err, ErrGrant)
		a.Equal(id, serviceRead(t, s, broker.ref, broker.address.Key()).Identity())
	})
}

func TestTrustSlotReservation(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	id := syntheticPeer(t, 45)
	relay, broker := testTarget(t, serviceaddr.Relay), testTarget(t, serviceaddr.Broker)
	first := testGrant(t, s, broker, id)
	for range grantLimit - 2 {
		testGrant(t, s, relay, id)
	}
	// Race both roles for the last prospective or live slot.
	left := testProven(t, t.Context(), s, relay, id, false)
	right := testProven(t, t.Context(), s, broker, id, false)
	var wg sync.WaitGroup
	var r, b servicePermit
	var scope [32]byte
	var re, be error
	wg.Go(func() { r, scope, re = s.registerRelay(left, relayOrder{}) })
	wg.Go(func() { b, be = s.confirmBroker(right) })
	wg.Wait()
	winner := b
	if re == nil {
		a.ErrorIs(be, ErrRequestLimit)
		a.Zero(b)
		a.NotZero(scope)
		winner = r
	} else {
		a.NoError(be)
		a.ErrorIs(re, ErrRequestLimit)
		a.Zero(r)
		a.Zero(scope)
	}
	for _, goal := range []serviceTarget{broker, relay} {
		ticket := testProven(t, t.Context(), s, goal, id, false)
		if goal.role == serviceaddr.Broker {
			_, err := s.confirmBroker(ticket)
			a.ErrorIs(err, ErrRequestLimit)
		} else {
			_, out, err := s.registerRelay(ticket, relayOrder{})
			a.ErrorIs(err, ErrRequestLimit)
			a.Zero(out)
		}
		requestDone(t, ticket, true)
	}
	s.cancelRequest(winner.setup)
	last := testGrant(t, s, broker, id)
	a.Len(s.trust.live, grantLimit)
	s.dropGrant(first)
	extra := testGrant(t, s, relay, id)
	a.NoError(s.Close())
	grantDone(t, extra, true)
	grantDone(t, last, true)
	a.Empty(s.trust.live)
	a.Empty(s.trust.pending)
}

func TestTrustCapacityChangesBeforeRelease(t *testing.T) {
	a := require.New(t)
	s := memoryServices(t)
	goal := testTarget(t, serviceaddr.Broker)
	id := syntheticPeer(t, 1)
	ticket := testProven(t, t.Context(), s, goal, id, false)
	for i := range servicepin.InstallationLimit {
		ref := servicepin.Installation{byte(i + 2)}
		key := serviceKey(t, "wss://test:443/"+string(rune('a'+i)))
		serviceEdit(t, s, serviceRead(t, s, ref, key), servicepin.Enroll, syntheticPeer(t, byte(i+2)))
	}
	permit, err := s.confirmBroker(ticket)
	a.ErrorIs(err, servicepin.ErrCapacity)
	a.Zero(permit)
	requestDone(t, ticket, true)
}

func BenchmarkTrustGrant(b *testing.B) {
	s := memoryServices(b)
	goal := testTarget(b, serviceaddr.Broker)
	id := syntheticPeer(b, 21)
	for range grantLimit - 1 {
		testGrant(b, s, goal, id)
	}
	b.ReportAllocs()
	for b.Loop() {
		ticket, err := s.startService(b.Context(), goal, provision{})
		if err != nil {
			b.Fatal(err)
		}
		_, err = s.proveService(ticket, serviceProof{ticket, id, goal.role})
		if err != nil {
			b.Fatal(err)
		}
		permit, err := s.confirmBroker(ticket)
		if err != nil {
			b.Fatal(err)
		}
		g, err := s.adoptBroker(permit, testReady())
		if err != nil {
			b.Fatal(err)
		}
		if _, err = s.brokerServiceID(b.Context(), g, goal); err != nil {
			b.Fatal(err)
		}
		s.dropGrant(g)
	}
}

func TestTrustDecisionClocks(t *testing.T) {
	a := require.New(t)
	now := time.Unix(1_800_000_000, 0)
	// Elapsed cutoff is later than the UTC deadline. A forward
	// jump consumes the offer even with a delayed timer.
	d := serviceDecision{last: now, end: now.Add(time.Minute), expiry: uint64(now.Unix() + 10)}
	a.NoError(d.check(now.Add(time.Second)))
	a.ErrorIs(d.check(now.Add(10*time.Second)), invitation.ErrExpired)
	a.ErrorIs(d.check(now), invitation.ErrClock)
	d.end = now.Add(2 * time.Second)
	a.ErrorIs(d.check(d.end), context.DeadlineExceeded)

	s := memoryServices(t)
	relay := testTarget(t, serviceaddr.Relay)
	permit := testRelease(t, t.Context(), s, relay, syntheticPeer(t, 32), false)
	at := time.Now()
	registered := serviceRegistered{at: at, offer: invitation.Acceptance{
		Instance: [16]byte{1}, Until: at.Add(time.Minute), Expiry: uint64(at.Unix()),
	}}
	g, err := s.adoptRelay(permit, registered)
	a.ErrorIs(err, invitation.ErrExpired)
	a.Nil(g)
	a.Zero(serviceRead(t, s, relay.ref, relay.address.Key()).Number())
}
