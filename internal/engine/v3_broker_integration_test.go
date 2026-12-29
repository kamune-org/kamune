//go:build kamune_v3_integration

package engine

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func portV3(t testing.TB) V3TestBrokers {
	t.Helper()
	o, err := V3TestMemory()
	a := require.New(t)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	return o.Brokers
}

func brokerTestPath(t testing.TB) (V3TestBrokerTarget, V3TestBrokerAttempt) {
	t.Helper()
	addr, err := serviceaddr.Parse("udp://192.0.2.1:9000", serviceaddr.Broker, serviceaddr.Manual)
	require.New(t).NoError(err)
	return V3TestBrokerTarget{
		Address: addr, Installation: servicepin.Installation{1}, Role: V3TestListen,
	}, V3TestBrokerAttempt{
		Local: netip.MustParseAddrPort("10.0.0.1:5000"), Remote: netip.MustParseAddrPort("192.0.2.1:9000"),
		Socket: 1, Attempt: [16]byte{1}, Role: V3TestListen,
	}
}

func brokerTestProof(t testing.TB, setup V3TestBrokerSetup, path V3TestBrokerAttempt, lost <-chan struct{}, id attest.PublicIdentity) (V3TestBrokerConfirm, V3TestBrokerChannel) {
	t.Helper()
	a := require.New(t)
	x, err := setup.Claim(path, lost)
	a.NoError(err)
	observed := netip.MustParseAddrPort("203.0.113.1:6000")
	c, q, err := x.Proof(path, id, observed)
	a.NoError(err)
	a.Zero(q)
	a.NoError(c.Check(t.Context(), path))
	return c, V3TestBrokerChannel{
		V3TestBrokerAttempt: path, Observed: observed, Identity: id, First: c.First(),
		Channel: [16]byte{4}, Age: 3600, Idle: 120, Records: 1 << 20, Bytes: 1 << 30,
	}
}

func TestV3BrokerPinnedHandoff(t *testing.T) {
	a := require.New(t)
	b := portV3(t)
	target, path := brokerTestPath(t)
	id := syntheticV3Peer(t, 71)
	setup, err := b.Begin(t.Context(), target, attest.PublicIdentity{})
	a.NoError(err)
	lost := make(chan struct{})
	x, err := setup.Claim(path, lost)
	a.NoError(err)
	c, q, err := x.Proof(path, id, path.Local)
	a.ErrorIs(err, ErrV3ApprovalRequired)
	a.Zero(c)
	a.Equal(id, q.Candidate())
	<-x.Done()
	a.ErrorIs(x.WireContext().Err(), context.Canceled)
	setup.Cancel()
	close(lost)
	other := portV3(t)
	_, err = other.Approve(q, id)
	a.ErrorIs(err, ErrV3TestOnly)
	fresh, err := b.Approve(q, id)
	a.NoError(err)
	_, err = b.Approve(q, id)
	a.ErrorIs(err, ErrV3Request)
	path.Attempt[0]++
	lost = make(chan struct{})
	c, channel := brokerTestProof(t, fresh, path, lost, id)
	_, err = setup.Claim(path, lost)
	a.ErrorIs(err, ErrV3Request)
	_, err = fresh.Claim(path, lost)
	a.ErrorIs(err, ErrV3Request)
	zero := V3TestBrokerGrant{}
	got, err := zero.ServiceID(t.Context(), channel)
	a.ErrorIs(err, ErrV3Grant)
	a.Zero(got)
	changed := []func(*V3TestBrokerChannel){
		func(ch *V3TestBrokerChannel) { ch.Local = ch.Remote },
		func(ch *V3TestBrokerChannel) { ch.Remote = ch.Local },
		func(ch *V3TestBrokerChannel) { ch.Socket++ },
		func(ch *V3TestBrokerChannel) { ch.Role = V3TestDial },
		func(ch *V3TestBrokerChannel) { ch.Attempt[0]++ },
		func(ch *V3TestBrokerChannel) { ch.Identity = syntheticV3Peer(t, 72) },
		func(ch *V3TestBrokerChannel) { ch.Observed = ch.Local },
		func(ch *V3TestBrokerChannel) { ch.First = ch.First.Add(1) },
	}
	for _, edit := range changed {
		wrong := channel
		edit(&wrong)
		g, err := c.Ready(wrong)
		a.ErrorIs(err, ErrV3Request)
		a.Zero(g)
	}
	g, err := c.Ready(channel)
	a.NoError(err)
	a.ErrorIs(c.Check(t.Context(), path), ErrV3Request)
	_, err = c.Ready(channel)
	a.ErrorIs(err, ErrV3Request)
	fresh.Cancel()
	changed = append(changed,
		func(ch *V3TestBrokerChannel) { ch.Channel[0]++ },
		func(ch *V3TestBrokerChannel) { ch.Age-- },
		func(ch *V3TestBrokerChannel) { ch.Idle-- },
		func(ch *V3TestBrokerChannel) { ch.Records-- },
		func(ch *V3TestBrokerChannel) { ch.Bytes-- })
	for _, edit := range changed {
		wrong := channel
		edit(&wrong)
		got, err := g.ServiceID(t.Context(), wrong)
		a.ErrorIs(err, ErrV3Grant)
		a.Zero(got)
	}
	want, err := id.BrokerServiceID()
	a.NoError(err)
	got, err = g.ServiceID(t.Context(), channel)
	a.NoError(err)
	a.Equal(want, got)
	// New proof, new socket, new address, same selected deployment.
	target.Address, err = serviceaddr.Parse("udp://192.0.2.2:9000", serviceaddr.Broker, serviceaddr.Manual)
	a.NoError(err)
	target.Role = V3TestDial
	replacement := syntheticV3Peer(t, 73)
	q, err = b.Replace(t.Context(), target, replacement)
	a.NoError(err)
	fresh, err = b.Approve(q, replacement)
	a.NoError(err)
	path.Attempt[0]++
	path.Role = V3TestDial
	path.Socket++
	path.Remote = netip.MustParseAddrPort("192.0.2.2:9000")
	end := make(chan struct{})
	next, bound := brokerTestProof(t, fresh, path, end, replacement)
	got, err = g.ServiceID(t.Context(), channel)
	a.NoError(err)
	a.Equal(want, got)
	newGrant, err := next.Ready(bound)
	a.NoError(err)
	<-g.Done()
	_, err = g.ServiceID(t.Context(), channel)
	a.ErrorIs(err, ErrV3Grant)
	g.Close()
	close(lost)
	got, err = newGrant.ServiceID(t.Context(), bound)
	a.NoError(err)
	a.NotEqual(want, got)
	close(end)
	got, err = newGrant.ServiceID(t.Context(), bound)
	a.ErrorIs(err, ErrV3Grant)
	a.Zero(got)
	<-newGrant.Done()
	newGrant.Close()
}

func TestV3BrokerClaimOnce(t *testing.T) {
	a := require.New(t)
	b := portV3(t)
	target, path := brokerTestPath(t)
	id := syntheticV3Peer(t, 39)
	lost := make(chan struct{})
	for _, edit := range []func(*V3TestBrokerAttempt){
		func(p *V3TestBrokerAttempt) { p.Socket = 0 },
		func(p *V3TestBrokerAttempt) { p.Attempt = [16]byte{} },
		func(p *V3TestBrokerAttempt) { p.Local = p.Remote },
		func(p *V3TestBrokerAttempt) { p.Local = netip.AddrPort{} },
		func(p *V3TestBrokerAttempt) { p.Remote = p.Local },
		func(p *V3TestBrokerAttempt) { p.Role = V3TestDial },
	} {
		setup, err := b.Begin(t.Context(), target, id)
		a.NoError(err)
		wrong := path
		edit(&wrong)
		_, err = setup.Claim(wrong, lost)
		a.ErrorIs(err, ErrV3ServiceTrust)
		_, err = setup.Claim(path, lost)
		a.ErrorIs(err, ErrV3Request)
	}
	setup, err := b.Begin(t.Context(), target, id)
	a.NoError(err)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := range 2 {
		alias, p := setup, path
		p.Socket += uint64(i)
		wg.Go(func() {
			_, err := alias.Claim(p, lost)
			results <- err
		})
	}
	wg.Wait()
	first, last := <-results, <-results
	if first != nil {
		first, last = last, first
	}
	a.NoError(first)
	a.ErrorIs(last, ErrV3Request)
	setup.Cancel()
	for _, edit := range []func(*V3TestBrokerTarget){
		func(t *V3TestBrokerTarget) { t.Role = 0 },
		func(t *V3TestBrokerTarget) { t.Automatic = true },
		func(t *V3TestBrokerTarget) { t.Address = serviceaddr.Address{} },
		func(g *V3TestBrokerTarget) { g.Address = targetV3(t, serviceaddr.Relay).address },
	} {
		goal := target
		edit(&goal)
		_, err = b.Begin(t.Context(), goal, id)
		a.ErrorIs(err, ErrV3ServiceTrust)
	}

	// A canonical name can start setup, but the caller cannot choose
	// the remote IP or even use the right port before resolution.
	named := target
	named.Address = targetV3(t, serviceaddr.Broker).address
	setup, err = b.Begin(t.Context(), named, id)
	a.NoError(err)
	path.Remote = netip.AddrPortFrom(path.Remote.Addr(), 1900)
	_, err = setup.Claim(path, lost)
	a.ErrorIs(err, ErrV3ServiceTrust)
	_, err = setup.Resolve()
	a.ErrorIs(err, ErrV3Request)
}

func TestV3BrokerHandoffClocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b := portV3(t)
		target, path := brokerTestPath(t)
		id := syntheticV3Peer(t, 19)
		lost := make(chan struct{})
		start := time.Now()
		setup, err := b.Begin(t.Context(), target, id)
		a.NoError(err)
		time.Sleep(4 * time.Second)
		x, err := setup.Claim(path, lost)
		a.NoError(err)
		end, ok := x.WireContext().Deadline()
		a.True(ok)
		a.Equal(start.Add(10*time.Second), end)
		time.Sleep(6 * time.Second)
		synctest.Wait()
		<-x.Done()
		_, _, err = x.Proof(path, id, path.Local)
		a.ErrorIs(err, ErrV3Request)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		setup, err = b.Begin(ctx, target, id)
		a.NoError(err)
		path.Attempt[0]++
		c, ch := brokerTestProof(t, setup, path, lost, id)
		ch.Idle = 2
		time.Sleep(500 * time.Millisecond)
		g, err := c.Ready(ch)
		a.NoError(err)
		cancel()
		time.Sleep(1500*time.Millisecond - 1)
		_, err = g.ServiceID(t.Context(), ch)
		a.NoError(err)
		time.Sleep(time.Nanosecond)
		got, err := g.ServiceID(t.Context(), ch)
		a.ErrorIs(err, ErrV3Grant)
		a.Zero(got)
		<-g.Done()
	})
}

func TestV3BrokerReadyLimits(t *testing.T) {
	a := require.New(t)
	b := portV3(t)
	target, path := brokerTestPath(t)
	id := syntheticV3Peer(t, 19)
	for _, edit := range []func(*V3TestBrokerChannel){
		func(ch *V3TestBrokerChannel) { ch.Age++ },
		func(ch *V3TestBrokerChannel) { ch.Idle++ },
		func(ch *V3TestBrokerChannel) { ch.Records++ },
		func(ch *V3TestBrokerChannel) { ch.Bytes++ },
		func(ch *V3TestBrokerChannel) { ch.Idle = 0 },
		func(ch *V3TestBrokerChannel) { ch.Channel = [16]byte{} },
	} {
		setup, err := b.Begin(t.Context(), target, id)
		a.NoError(err)
		path.Attempt[0]++
		c, ch := brokerTestProof(t, setup, path, make(chan struct{}), id)
		edit(&ch)
		g, err := c.Ready(ch)
		a.ErrorIs(err, ErrV3ServiceTrust)
		a.Zero(g)
		a.ErrorIs(c.Check(t.Context(), path), ErrV3Request)
	}
	a.Zero(serviceReadV3(t, b.store, target.Installation, target.Address.Key()).Number())
}

func TestV3BrokerAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		b := portV3(t)
		goal, route := brokerTestPath(t)
		id := syntheticV3Peer(t, 32)
		setup, err := b.Begin(t.Context(), goal, id)
		a.NoError(err)
		lost := make(chan struct{})
		c, ch := brokerTestProof(t, setup, route, lost, id)
		ch.Idle, ch.Age = 1, 5
		g, err := c.Ready(ch)
		a.NoError(err)
		wrong := ch
		wrong.Socket++
		_, empty, err := g.Activate(t.Context(), wrong)
		a.ErrorIs(err, ErrV3Grant)
		a.Zero(empty)
		type result struct {
			owner V3TestBrokerAuthority
			id    [32]byte
			err   error
		}
		results := make(chan result, 2)
		for range 2 {
			alias := g
			go func() {
				owner, id, err := alias.Activate(t.Context(), ch)
				results <- result{owner, id, err}
			}()
		}
		winner, loser := <-results, <-results
		if winner.err != nil {
			winner, loser = loser, winner
		}
		a.NoError(winner.err)
		a.ErrorIs(loser.err, ErrV3Grant)
		a.Zero(loser.owner)
		a.Zero(loser.id)
		expected, err := id.BrokerServiceID()
		a.NoError(err)
		a.Equal(expected, winner.id)
		_, err = winner.owner.Decide(wrong, expected)
		a.ErrorIs(err, ErrV3Grant)
		_, err = winner.owner.Decide(ch, [32]byte{})
		a.ErrorIs(err, ErrV3Grant)
		_, err = loser.owner.Decide(ch, expected)
		a.ErrorIs(err, ErrV3Grant)
		time.Sleep(2 * time.Second)
		// The original idle cutoff is now past. The protocol
		// owner independently checks its latest record activity.
		empty, err = g.ServiceID(t.Context(), ch)
		a.ErrorIs(err, ErrV3Grant)
		a.Zero(empty)
		at, err := winner.owner.Decide(ch, expected)
		a.NoError(err)
		a.Equal(time.Now(), at)
		time.Sleep(3 * time.Second)
		_, err = winner.owner.Decide(ch, expected)
		a.ErrorIs(err, ErrV3Grant)
		<-g.Done()
	})
}

type activeBrokerV3 struct {
	owner   V3TestBrokerAuthority
	grant   V3TestBrokerGrant
	channel V3TestBrokerChannel
	service [32]byte
	lost    chan struct{}
}

func (x activeBrokerV3) check() error {
	_, err := x.owner.Decide(x.channel, x.service)
	return err
}

func activeBrokerTestV3(t testing.TB, b V3TestBrokers, ref, attempt byte) activeBrokerV3 {
	t.Helper()
	a := require.New(t)
	goal, route := brokerTestPath(t)
	goal.Installation[0] = ref
	if ref != 1 {
		var err error
		goal.Address, err = serviceaddr.Parse("udp://192.0.2.2:9000", serviceaddr.Broker, serviceaddr.Manual)
		a.NoError(err)
		route.Remote = netip.MustParseAddrPort("192.0.2.2:9000")
	}
	route.Socket = uint64(attempt)
	route.Attempt[0] = attempt
	id := syntheticV3Peer(t, ref)
	setup, err := b.Begin(t.Context(), goal, id)
	a.NoError(err)
	lost := make(chan struct{})
	c, ch := brokerTestProof(t, setup, route, lost, id)
	ch.Channel[0] = attempt
	g, err := c.Ready(ch)
	a.NoError(err)
	owner, service, err := g.Activate(t.Context(), ch)
	a.NoError(err)
	return activeBrokerV3{owner, g, ch, service, lost}
}

func TestV3BrokerAuthorityBatch(t *testing.T) {
	a := require.New(t)
	b := portV3(t)
	first := activeBrokerTestV3(t, b, 1, 1)
	second := activeBrokerTestV3(t, b, 1, 2)
	unrelated := activeBrokerTestV3(t, b, 2, 3)
	s := b.store
	// A storage wait on its own cannot block an active decision.
	s.mu.Lock()
	err := first.check()
	s.mu.Unlock()
	a.NoError(err)
	// Hold the batch between two retirements. Once the first
	// signal is observable a later decision cannot admit the sibling.
	s.mu.Lock()
	s.trust.gate.Lock()
	s.retireGrant(first.grant.binding.grant)
	<-first.grant.Done()
	started := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		close(started)
		result <- second.check()
	}()
	<-started
	s.retireGrant(second.grant.binding.grant)
	s.trust.gate.Unlock()
	s.mu.Unlock()
	a.ErrorIs(<-result, ErrV3Grant)
	a.ErrorIs(first.check(), ErrV3Grant)
	a.NoError(unrelated.check())
	close(unrelated.lost)
	a.ErrorIs(unrelated.check(), ErrV3Grant)
}

func TestV3BrokerAuthorityReplacement(t *testing.T) {
	b := portV3(t)
	a := require.New(t)
	first := activeBrokerTestV3(t, b, 1, 1)
	second := activeBrokerTestV3(t, b, 1, 2)
	unrelated := activeBrokerTestV3(t, b, 2, 3)
	goal, _ := brokerTestPath(t)
	old := serviceReadV3(t, b.store, goal.Installation, goal.Address.Key())
	serviceEditV3(t, b.store, old, servicepin.Replace, syntheticV3Peer(t, 27))
	for _, g := range []activeBrokerV3{first, second} {
		a.ErrorIs(g.check(), ErrV3Grant)
		<-g.grant.Done()
	}
	a.NoError(unrelated.check())
	b.store.key.Close()
	a.ErrorIs(unrelated.check(), ErrV3Grant)
	a.NoError(b.store.Close())
	<-unrelated.grant.Done()
}
