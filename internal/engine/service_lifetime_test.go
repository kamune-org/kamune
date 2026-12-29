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

func TestV3TrustConcurrentAdoption(t *testing.T) {
	for _, replace := range []bool{false, true} {
		s := memoryServicesV3(t)
		a := require.New(t)
		relay, broker := targetV3(t, serviceaddr.Relay), targetV3(t, serviceaddr.Broker)
		broker.operation = v3Dial
		alias := *s
		var old *v3Grant
		if replace {
			old = grantV3(t, s, relay, syntheticV3Peer(t, 1))
		}
		left, right := syntheticV3Peer(t, 2), syntheticV3Peer(t, 3)
		r := releaseV3(t, t.Context(), s, relay, left, replace)
		b := releaseV3(t, t.Context(), &alias, broker, right, replace)
		type result struct {
			goal v3ServiceTarget
			id   attest.PublicIdentity
			g    *v3Grant
			err  error
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		go func() {
			<-start
			g, err := s.adoptRelay(r, v3Registered{at: time.Now()})
			results <- result{relay, left, g, err}
		}()
		go func() {
			<-start
			g, err := alias.adoptBroker(b, readyV3())
			results <- result{broker, right, g, err}
		}()
		close(start)
		winner, loser := <-results, <-results
		if winner.err != nil {
			winner, loser = loser, winner
		}
		a.NoError(winner.err)
		a.ErrorIs(loser.err, ErrV3Request)
		a.Nil(loser.g)
		requestDoneV3(t, r.setup, true)
		requestDoneV3(t, b.setup, true)
		active := activeV3(t, s, winner.g, winner.goal)
		a.Equal(winner.id, active.current.Identity())
		a.Equal(active.current, serviceReadV3(t, s, winner.goal.ref, winner.goal.address.Key()))
		other := serviceReadV3(t, s, loser.goal.ref, loser.goal.address.Key())
		a.Equal(winner.id, other.Identity())
		a.Equal(replace && loser.goal.role == serviceaddr.Relay, other.Associated())
		if replace {
			grantDoneV3(t, old, true)
			a.EqualValues(2, active.current.Number())
		} else {
			a.EqualValues(1, active.current.Number())
		}
		a.NoError(alias.Close())
		grantDoneV3(t, winner.g, true)
	}
}

func TestV3TrustAdoptionFailures(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	id := syntheticV3Peer(t, 28)
	relay, broker := targetV3(t, serviceaddr.Relay), targetV3(t, serviceaddr.Broker)
	for _, edit := range []func(*v3BrokerReady){
		func(r *v3BrokerReady) { r.channel = [16]byte{} },
		func(r *v3BrokerReady) { r.age = 0 },
		func(r *v3BrokerReady) { r.idle = -1 },
	} {
		permit := releaseV3(t, t.Context(), s, broker, id, false)
		ready := readyV3()
		edit(&ready)
		g, err := s.adoptBroker(permit, ready)
		a.ErrorIs(err, ErrV3ServiceTrust)
		a.Nil(g)
		requestDoneV3(t, permit.setup, true)
	}
	for _, edit := range []func(*v3Registered){
		func(r *v3Registered) { r.at = time.Time{} },
		func(r *v3Registered) { r.at = time.Now().Add(time.Hour) },
		func(r *v3Registered) { r.offer.Instance = [16]byte{} },
		func(r *v3Registered) { r.offer.Until = time.Time{} },
		func(r *v3Registered) { r.offer.Expiry = 0 },
	} {
		permit := releaseV3(t, t.Context(), s, relay, id, false)
		now := time.Now()
		registered := v3Registered{at: now, offer: invitation.Acceptance{
			Instance: [16]byte{5}, Until: now.Add(time.Second), Expiry: uint64(now.Unix() + 2),
		}}
		edit(&registered)
		g, err := s.adoptRelay(permit, registered)
		a.ErrorIs(err, ErrV3ServiceTrust)
		a.Nil(g)
		requestDoneV3(t, permit.setup, true)
	}
	ctx, cancel := context.WithCancel(t.Context())
	permit := releaseV3(t, t.Context(), s, broker, id, false)
	cancel()
	a.ErrorIs(s.checkRelease(ctx, permit, broker.role), context.Canceled)
	requestDoneV3(t, permit.setup, true)
	permit = releaseV3(t, t.Context(), s, relay, id, false)
	s.cancelRequest(permit.setup) // refused, dropped or otherwise interrupted
	g, err := s.adoptRelay(permit, v3Registered{at: time.Now()})
	a.ErrorIs(err, ErrV3Request)
	a.Nil(g)
	a.Zero(serviceReadV3(t, s, broker.ref, broker.address.Key()).Number())
	a.Zero(serviceReadV3(t, s, relay.ref, relay.address.Key()).Number())
	current := grantV3(t, s, broker, id)
	wait := releaseV3(t, t.Context(), s, relay, id, false)
	s.key.Close()
	scope, err := s.brokerServiceID(t.Context(), current, broker)
	a.ErrorIs(err, ErrV3Closed)
	a.Zero(scope)
	grantDoneV3(t, current, true)
	requestDoneV3(t, wait.setup, true)
}

func TestV3TrustOriginalClocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := memoryServicesV3(t)
		a := require.New(t)
		id := syntheticV3Peer(t, 20)
		relay, broker := targetV3(t, serviceaddr.Relay), targetV3(t, serviceaddr.Broker)
		r := releaseV3(t, t.Context(), s, relay, id, false)
		now := time.Now()
		registered := v3Registered{at: now, offer: invitation.Acceptance{
			Until: now.Add(time.Second), Instance: [16]byte{1}, Expiry: uint64(now.Unix() + 1),
		}}
		time.Sleep(time.Second)
		g, err := s.adoptRelay(r, registered)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Nil(g)
		ready := readyV3()
		ready.idle = 2 * time.Second
		b := releaseV3(t, t.Context(), s, broker, id, false)
		time.Sleep(time.Second)
		a.NoError(s.checkRelease(t.Context(), b, broker.role))
		time.Sleep(time.Second)
		g, err = s.adoptBroker(b, ready)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.Nil(g)
		a.Zero(serviceReadV3(t, s, broker.ref, broker.address.Key()).Number())
		ticket := provenV3(t, t.Context(), s, broker, id, false)
		time.Sleep(9 * time.Second)
		b, err = s.confirmBroker(ticket)
		a.NoError(err)
		time.Sleep(time.Second)
		synctest.Wait()
		_, err = s.adoptBroker(b, ready)
		a.ErrorIs(err, ErrV3Request)
		a.Zero(serviceReadV3(t, s, broker.ref, broker.address.Key()).Number())

		// A successful handoff detaches the setup context. A late
		// Ready or retry can never refresh the channel age.
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		b = releaseV3(t, ctx, s, broker, id, false)
		time.Sleep(time.Second)
		a.NoError(s.checkRelease(t.Context(), b, broker.role))
		ready = readyV3()
		ready.age = 15 * time.Second
		g, err = s.adoptBroker(b, ready)
		a.NoError(err)
		cancel()
		time.Sleep(14*time.Second - 1)
		synctest.Wait()
		a.Equal(b, activeV3(t, s, g, broker).permit)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		grantDoneV3(t, g, true)
		_, err = s.brokerServiceID(t.Context(), g, broker)
		a.ErrorIs(err, ErrV3Grant)
		a.Equal(id, serviceReadV3(t, s, broker.ref, broker.address.Key()).Identity())
	})
}

func TestV3TrustSlotReservation(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	id := syntheticV3Peer(t, 45)
	relay, broker := targetV3(t, serviceaddr.Relay), targetV3(t, serviceaddr.Broker)
	first := grantV3(t, s, broker, id)
	for range v3GrantLimit - 2 {
		grantV3(t, s, relay, id)
	}
	// Race both roles for the last prospective or live slot.
	left := provenV3(t, t.Context(), s, relay, id, false)
	right := provenV3(t, t.Context(), s, broker, id, false)
	var wg sync.WaitGroup
	var r, b v3Permit
	var scope [32]byte
	var re, be error
	wg.Go(func() { r, scope, re = s.registerRelay(left, v3RelayOrder{}) })
	wg.Go(func() { b, be = s.confirmBroker(right) })
	wg.Wait()
	winner := b
	if re == nil {
		a.ErrorIs(be, ErrV3RequestLimit)
		a.Zero(b)
		a.NotZero(scope)
		winner = r
	} else {
		a.NoError(be)
		a.ErrorIs(re, ErrV3RequestLimit)
		a.Zero(r)
		a.Zero(scope)
	}
	for _, goal := range []v3ServiceTarget{broker, relay} {
		ticket := provenV3(t, t.Context(), s, goal, id, false)
		if goal.role == serviceaddr.Broker {
			_, err := s.confirmBroker(ticket)
			a.ErrorIs(err, ErrV3RequestLimit)
		} else {
			_, out, err := s.registerRelay(ticket, v3RelayOrder{})
			a.ErrorIs(err, ErrV3RequestLimit)
			a.Zero(out)
		}
		requestDoneV3(t, ticket, true)
	}
	s.cancelRequest(winner.setup)
	last := grantV3(t, s, broker, id)
	a.Len(s.trust.live, v3GrantLimit)
	s.dropGrant(first)
	extra := grantV3(t, s, relay, id)
	a.NoError(s.Close())
	grantDoneV3(t, extra, true)
	grantDoneV3(t, last, true)
	a.Empty(s.trust.live)
	a.Empty(s.trust.pending)
}

func TestV3TrustCapacityChangesBeforeRelease(t *testing.T) {
	a := require.New(t)
	s := memoryServicesV3(t)
	goal := targetV3(t, serviceaddr.Broker)
	id := syntheticV3Peer(t, 1)
	ticket := provenV3(t, t.Context(), s, goal, id, false)
	for i := range servicepin.InstallationLimit {
		ref := servicepin.Installation{byte(i + 2)}
		key := serviceKeyV3(t, "wss://test:443/"+string(rune('a'+i)))
		serviceEditV3(t, s, serviceReadV3(t, s, ref, key), servicepin.Enroll, syntheticV3Peer(t, byte(i+2)))
	}
	permit, err := s.confirmBroker(ticket)
	a.ErrorIs(err, servicepin.ErrCapacity)
	a.Zero(permit)
	requestDoneV3(t, ticket, true)
}

func BenchmarkV3TrustGrant(b *testing.B) {
	s := memoryServicesV3(b)
	goal := targetV3(b, serviceaddr.Broker)
	id := syntheticV3Peer(b, 21)
	for range v3GrantLimit - 1 {
		grantV3(b, s, goal, id)
	}
	b.ReportAllocs()
	for b.Loop() {
		ticket, err := s.startService(b.Context(), goal, v3Provision{})
		if err != nil {
			b.Fatal(err)
		}
		_, err = s.proveService(ticket, v3Proof{ticket, id, goal.role})
		if err != nil {
			b.Fatal(err)
		}
		permit, err := s.confirmBroker(ticket)
		if err != nil {
			b.Fatal(err)
		}
		g, err := s.adoptBroker(permit, readyV3())
		if err != nil {
			b.Fatal(err)
		}
		if _, err = s.brokerServiceID(b.Context(), g, goal); err != nil {
			b.Fatal(err)
		}
		s.dropGrant(g)
	}
}

func TestV3TrustDecisionClocks(t *testing.T) {
	a := require.New(t)
	now := time.Unix(1_800_000_000, 0)
	// Elapsed cutoff is later than the UTC deadline. A forward
	// jump consumes the offer even with a delayed timer.
	d := v3Decision{last: now, end: now.Add(time.Minute), expiry: uint64(now.Unix() + 10)}
	a.NoError(d.check(now.Add(time.Second)))
	a.ErrorIs(d.check(now.Add(10*time.Second)), invitation.ErrExpired)
	a.ErrorIs(d.check(now), invitation.ErrClock)
	d.end = now.Add(2 * time.Second)
	a.ErrorIs(d.check(d.end), context.DeadlineExceeded)

	s := memoryServicesV3(t)
	relay := targetV3(t, serviceaddr.Relay)
	permit := releaseV3(t, t.Context(), s, relay, syntheticV3Peer(t, 32), false)
	at := time.Now()
	registered := v3Registered{at: at, offer: invitation.Acceptance{
		Instance: [16]byte{1}, Until: at.Add(time.Minute), Expiry: uint64(at.Unix()),
	}}
	g, err := s.adoptRelay(permit, registered)
	a.ErrorIs(err, invitation.ErrExpired)
	a.Nil(g)
	a.Zero(serviceReadV3(t, s, relay.ref, relay.address.Key()).Number())
}
