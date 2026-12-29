package broker

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func service(t testing.TB, clock *testClock, l setupLimits) *setupService {
	t.Helper()
	d := testDeployment(t)
	s, err := newSetupService(clock, serverAddr, serverRoute.socket, d.Broker(), l)
	require.New(t).NoError(err)
	t.Cleanup(s.close)
	return s
}

type servicePeer struct {
	s                             *setupService
	route                         wireRoute
	client                        setupAttempt
	id                            wireID
	probe, cookie, confirm, ready []byte
	c, flight                     [][]byte
}

func probePeer(t testing.TB, s *setupService, addr netip.AddrPort) *servicePeer {
	t.Helper()
	route := wireRoute{local: addr, remote: s.local, socket: 1}
	reservation := setupReservation{clock: s.registry.clock, route: route, limits: testLimits(), budget: setupBudget}
	approval := setupApproval{pin: s.signer.Identity(), route: route}
	client, probe, err := begin(reservation, approval)
	require.New(t).NoError(err)
	t.Cleanup(client.close)
	return &servicePeer{
		s: s, client: client, probe: probe[0], id: client.state.id,
		route: wireRoute{local: s.local, remote: addr, socket: s.socket},
	}
}

func (p *servicePeer) send(t testing.TB, packet []byte, count int) [][]byte {
	t.Helper()
	wire, err := p.s.receive(p.route, packet)
	a := require.New(t)
	a.NoError(err)
	a.Len(wire, count)
	return wire
}

func (p *servicePeer) reject(t testing.TB, packet []byte, want error) {
	t.Helper()
	wire, err := p.s.receive(p.route, packet)
	a := require.New(t)
	a.ErrorIs(err, want)
	a.Empty(wire)
}

func (p *servicePeer) challenge(t testing.TB) {
	t.Helper()
	p.cookie = p.send(t, p.probe, 1)[0]
	result, err := p.client.feed(p.client.state.route, p.cookie)
	require.New(t).NoError(err)
	p.c = result.wire
}

func (p *servicePeer) answer(t testing.TB) {
	t.Helper()
	p.challenge(t)
	p.send(t, p.c[1], 0)
	p.flight = p.send(t, p.c[0], 7)
}

func (p *servicePeer) prove(t testing.TB) {
	t.Helper()
	reply, err := deliver(t, p.client, p.flight)
	require.New(t).NoError(err)
	p.confirm = reply.wire[0]
}

func (p *servicePeer) install(t testing.TB) registryPeer {
	t.Helper()
	a := require.New(t)
	_, err := p.client.feed(p.client.state.route, p.ready)
	a.NoError(err)
	client, err := takeRecords(p.client)
	a.NoError(err)
	t.Cleanup(client.close)
	p.s.mu.Lock()
	server := p.s.entries[p.id].channel
	p.s.mu.Unlock()
	a.Equal(client.ch.id, server.id)
	a.NotSame(client.ch.keys, server.keys)
	a.Equal(*client.ch.keys, *server.keys)
	return registryPeer{p.s.registry, client, recordState{ch: server}}
}

func (p *servicePeer) join(t testing.TB) registryPeer {
	t.Helper()
	p.answer(t)
	p.prove(t)
	p.ready = p.send(t, p.confirm, 1)[0]
	return p.install(t)
}

func TestSetupServiceReady(t *testing.T) {
	a := require.New(t)
	now := newTestClock()
	s := service(t, now, setupCaps())
	p := probePeer(t, s, clientAddr)
	p.challenge(t)
	a.Empty(s.entries)
	a.Empty(s.reserved)
	a.Zero(s.quota.total)
	wrong := bytes.Clone(p.c[0])
	wrong[40]++
	p.reject(t, wrong, errCookie)
	a.Empty(s.entries)
	a.Empty(s.quota.ips)
	p.send(t, p.c[1], 0)
	p.send(t, p.c[1], 0)
	a.Equal(budgetCounts{1, 1, 1}, s.quota.total)
	e := s.entries[p.id]
	a.Len(e.partial.client, clientLen)
	a.True(s.reserved[e.id])
	p.reject(t, p.probe, errConflict)
	p.flight = p.send(t, p.c[0], 7)
	old := e.partial.attempt.state
	keys := old.pending.keys
	oldReady := old.pending.ready
	a.Empty(s.registry.byID)
	a.EqualValues(1, s.quota.global.used[signWork])
	p.reject(t, p.c[1], errRetries)
	now.move(250*time.Millisecond - 1)
	p.reject(t, p.c[0], errRetries)
	now.move(1)
	bad := bytes.Clone(p.c[1])
	bad[clientOffset]++
	p.reject(t, bad, errConflict)
	retry := p.send(t, p.c[0], 7)
	a.Equal(p.flight, retry)
	retry[0][serverOffset]++
	p.reject(t, p.c[1], errRetries)
	now.move(500 * time.Millisecond)
	a.Equal(p.flight, p.send(t, p.c[1], 7))
	now.move(time.Second)
	p.reject(t, p.c[0], errRetries)
	a.EqualValues(1, s.quota.total.pending)
	a.Same(keys, old.pending.keys)
	p.prove(t)
	other := p.route
	other.socket++
	_, err := s.receive(other, p.confirm)
	a.ErrorIs(err, errSource)
	other = p.route
	other.remote = otherAddr
	_, err = s.receive(other, p.confirm)
	a.ErrorIs(err, errSource)
	bad = bytes.Clone(p.confirm)
	bad[len(bad)-1]++
	p.reject(t, bad, errFinished)
	a.Empty(s.registry.byID)
	first := p.send(t, p.confirm, 1)[0]
	start := now.Now()
	a.Equal(budgetCounts{0, 1, 1}, s.quota.total)
	a.Nil(e.partial)
	a.Nil(old.pending)
	a.Zero(*oldReady)
	a.Nil(old.flight)
	a.Same(keys, e.channel.keys)
	a.Len(s.registry.byID, 1)
	a.Equal(start, e.channel.start)
	p.reject(t, bad, errFinished)
	p.reject(t, p.confirm, errRetries)
	p.reject(t, p.c[1], errFlight)
	// Lose the first Ready. A retry hands out a detached copy.
	copyOfFirst := bytes.Clone(first)
	first[38]++
	now.move(250 * time.Millisecond)
	p.ready = p.send(t, p.confirm, 1)[0]
	a.Equal(copyOfFirst, p.ready)
	l := own(t, p.install(t), roleListen)
	h, replies := l.start(t, testListener(1))
	a.Same(h, l.accept(t, replies.sender).handle)
	c := e.channel
	rx, tx, window, active := c.rx, c.tx, c.window, c.active
	a.EqualValues(1, rx.records)
	a.EqualValues(1, tx.records)
	now.move(500*time.Millisecond - 1)
	p.reject(t, p.confirm, errRetries)
	now.move(1)
	a.Equal(p.ready, p.send(t, p.confirm, 1)[0])
	a.Nil(e.ready)
	p.reject(t, p.confirm, errFlight)
	a.Same(c, s.registry.byID[c.id].journal.channel)
	a.Equal(start, c.start)
	a.Equal(active, c.active)
	a.Equal(rx, c.rx)
	a.Equal(tx, c.tx)
	a.Equal(window, c.window)
	a.Len(s.registry.waiting, 1)
}
