package broker

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func serviceV3(t testing.TB, clock *clockV3, l v3SetupLimits) *v3SetupService {
	t.Helper()
	d := deploymentV3(t)
	s, err := newSetupServiceV3(clock, serverAddrV3, serverRouteV3.socket, d.Broker(), l)
	require.New(t).NoError(err)
	t.Cleanup(s.close)
	return s
}

type servicePeerV3 struct {
	s                             *v3SetupService
	route                         v3Route
	client                        v3Attempt
	id                            v3ID
	probe, cookie, confirm, ready []byte
	c, flight                     [][]byte
}

func probePeerV3(t testing.TB, s *v3SetupService, addr netip.AddrPort) *servicePeerV3 {
	t.Helper()
	route := v3Route{local: addr, remote: s.local, socket: 1}
	reservation := v3Reservation{clock: s.registry.clock, route: route, limits: capsV3(), budget: v3SetupBudget}
	approval := v3Approval{pin: s.signer.Identity(), route: route}
	client, probe, err := beginV3(reservation, approval)
	require.New(t).NoError(err)
	t.Cleanup(client.close)
	return &servicePeerV3{
		s: s, client: client, probe: probe[0], id: client.state.id,
		route: v3Route{local: s.local, remote: addr, socket: s.socket},
	}
}

func (p *servicePeerV3) send(t testing.TB, packet []byte, count int) [][]byte {
	t.Helper()
	wire, err := p.s.receive(p.route, packet)
	a := require.New(t)
	a.NoError(err)
	a.Len(wire, count)
	return wire
}

func (p *servicePeerV3) reject(t testing.TB, packet []byte, want error) {
	t.Helper()
	wire, err := p.s.receive(p.route, packet)
	a := require.New(t)
	a.ErrorIs(err, want)
	a.Empty(wire)
}

func (p *servicePeerV3) challenge(t testing.TB) {
	t.Helper()
	p.cookie = p.send(t, p.probe, 1)[0]
	result, err := p.client.feed(p.client.state.route, p.cookie)
	require.New(t).NoError(err)
	p.c = result.wire
}

func (p *servicePeerV3) answer(t testing.TB) {
	t.Helper()
	p.challenge(t)
	p.send(t, p.c[1], 0)
	p.flight = p.send(t, p.c[0], 7)
}

func (p *servicePeerV3) prove(t testing.TB) {
	t.Helper()
	reply, err := deliverV3(t, p.client, p.flight)
	require.New(t).NoError(err)
	p.confirm = reply.wire[0]
}

func (p *servicePeerV3) install(t testing.TB) registryPeerV3 {
	t.Helper()
	a := require.New(t)
	_, err := p.client.feed(p.client.state.route, p.ready)
	a.NoError(err)
	client, err := takeRecordsV3(p.client)
	a.NoError(err)
	t.Cleanup(client.close)
	p.s.mu.Lock()
	server := p.s.entries[p.id].channel
	p.s.mu.Unlock()
	a.Equal(client.ch.id, server.id)
	a.NotSame(client.ch.keys, server.keys)
	a.Equal(*client.ch.keys, *server.keys)
	return registryPeerV3{p.s.registry, client, v3Records{ch: server}}
}

func (p *servicePeerV3) join(t testing.TB) registryPeerV3 {
	t.Helper()
	p.answer(t)
	p.prove(t)
	p.ready = p.send(t, p.confirm, 1)[0]
	return p.install(t)
}

func TestV3SetupServiceReady(t *testing.T) {
	a := require.New(t)
	now := timeV3()
	s := serviceV3(t, now, setupCapsV3())
	p := probePeerV3(t, s, clientAddrV3)
	p.challenge(t)
	a.Empty(s.entries)
	a.Empty(s.reserved)
	a.Zero(s.quota.total)
	wrong := bytes.Clone(p.c[0])
	wrong[40]++
	p.reject(t, wrong, errV3Cookie)
	a.Empty(s.entries)
	a.Empty(s.quota.ips)
	p.send(t, p.c[1], 0)
	p.send(t, p.c[1], 0)
	a.Equal(v3Counts{1, 1, 1}, s.quota.total)
	e := s.entries[p.id]
	a.Len(e.partial.client, v3CLen)
	a.True(s.reserved[e.id])
	p.reject(t, p.probe, errV3Conflict)
	p.flight = p.send(t, p.c[0], 7)
	old := e.partial.attempt.state
	keys := old.pending.keys
	oldReady := old.pending.ready
	a.Empty(s.registry.byID)
	a.EqualValues(1, s.quota.global.used[v3SignWork])
	p.reject(t, p.c[1], errV3Retries)
	now.move(250*time.Millisecond - 1)
	p.reject(t, p.c[0], errV3Retries)
	now.move(1)
	bad := bytes.Clone(p.c[1])
	bad[v3COffset]++
	p.reject(t, bad, errV3Conflict)
	retry := p.send(t, p.c[0], 7)
	a.Equal(p.flight, retry)
	retry[0][v3SOffset]++
	p.reject(t, p.c[1], errV3Retries)
	now.move(500 * time.Millisecond)
	a.Equal(p.flight, p.send(t, p.c[1], 7))
	now.move(time.Second)
	p.reject(t, p.c[0], errV3Retries)
	a.EqualValues(1, s.quota.total.pending)
	a.Same(keys, old.pending.keys)
	p.prove(t)
	other := p.route
	other.socket++
	_, err := s.receive(other, p.confirm)
	a.ErrorIs(err, errV3Source)
	other = p.route
	other.remote = otherAddrV3
	_, err = s.receive(other, p.confirm)
	a.ErrorIs(err, errV3Source)
	bad = bytes.Clone(p.confirm)
	bad[len(bad)-1]++
	p.reject(t, bad, errV3Finished)
	a.Empty(s.registry.byID)
	first := p.send(t, p.confirm, 1)[0]
	start := now.Now()
	a.Equal(v3Counts{0, 1, 1}, s.quota.total)
	a.Nil(e.partial)
	a.Nil(old.pending)
	a.Zero(*oldReady)
	a.Nil(old.flight)
	a.Same(keys, e.channel.keys)
	a.Len(s.registry.byID, 1)
	a.Equal(start, e.channel.start)
	p.reject(t, bad, errV3Finished)
	p.reject(t, p.confirm, errV3Retries)
	p.reject(t, p.c[1], errV3Flight)
	// Lose the first Ready. A retry hands out a detached copy.
	copyOfFirst := bytes.Clone(first)
	first[38]++
	now.move(250 * time.Millisecond)
	p.ready = p.send(t, p.confirm, 1)[0]
	a.Equal(copyOfFirst, p.ready)
	l := ownV3(t, p.install(t), v3Listen)
	h, replies := l.start(t, listenerV3(1))
	a.Same(h, l.accept(t, replies.sender).handle)
	c := e.channel
	rx, tx, window, active := c.rx, c.tx, c.window, c.active
	a.EqualValues(1, rx.records)
	a.EqualValues(1, tx.records)
	now.move(500*time.Millisecond - 1)
	p.reject(t, p.confirm, errV3Retries)
	now.move(1)
	a.Equal(p.ready, p.send(t, p.confirm, 1)[0])
	a.Nil(e.ready)
	p.reject(t, p.confirm, errV3Flight)
	a.Same(c, s.registry.byID[c.id].journal.channel)
	a.Equal(start, c.start)
	a.Equal(active, c.active)
	a.Equal(rx, c.rx)
	a.Equal(tx, c.tx)
	a.Equal(window, c.window)
	a.Len(s.registry.waiting, 1)
}
