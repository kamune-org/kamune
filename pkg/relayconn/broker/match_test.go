package broker

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

// The observed mapping belongs to the authenticated transcript. Use a
// different client socket and make the simulated broker see the NAT.
func mappedRecords(t testing.TB, route wireRoute, observed netip.AddrPort) (recordState, recordState) {
	t.Helper()
	return recordsAt(t, route, observed, newTestClock())
}

func recordsAt(t testing.TB, route wireRoute, observed netip.AddrPort, now *testClock) (recordState, recordState) {
	t.Helper()
	a := require.New(t)
	d := testDeployment(t)
	x := setupAt(t, d, setupApproval{route: route, pin: d.Identity()}, observed, now)
	x.toConfirm(t)
	pending := x.c.state.pending
	a.Equal(observed, readAddress(pending.observed[:]))
	_, err := takeRecords(x.c)
	a.ErrorIs(err, errFlight)
	x.issueReady(t)
	_, err = x.c.feed(route, x.ready)
	a.NoError(err)
	client, err := takeRecords(x.c)
	a.NoError(err)
	a.Zero(pending.observed)
	server, err := takeRecords(x.s)
	a.NoError(err)
	t.Cleanup(client.close)
	t.Cleanup(server.close)
	return client, server
}

func matchState(c recordState, p addressPolicy, self, peer netip.AddrPort, role byte) (association, operation) {
	examples := examples()
	reg, m := examples[2].op, examples[7].op
	reg.role, m.role = role, role
	m.self, m.peer = self, peer
	return association{
		register: reg, current: reg, self: self, channel: c.ch.id, addresses: p,
	}, m
}

func matchRecord(t testing.TB, s recordState, m operation) []byte {
	t.Helper()
	raw, err := m.encode(s2C, useReusable)
	require.New(t).NoError(err)
	return seal(t, s, raw)
}

func TestMatchObservedMapping(t *testing.T) {
	a := require.New(t)
	inside := netip.MustParseAddrPort("100.64.3.7:7101")
	public := netip.MustParseAddrPort("203.0.113.7:8202")
	privatePeer := netip.MustParseAddrPort("172.16.3.5:9000")
	for _, tc := range []struct {
		local, observed  netip.AddrPort
		allow, permitted bool
	}{
		{inside, public, false, false}, {inside, public, true, false},
		{public, inside, false, false}, {public, inside, true, true},
	} {
		for _, role := range []byte{roleListen, roleDial} {
			route := clientRoute
			route.local = tc.local
			c, s := mappedRecords(t, route, tc.observed)
			p := addrPolicy(t, tc.allow)
			owner, op := matchState(c, p, tc.observed, privatePeer, role)
			reply := func(aState association, match operation, want error) {
				t.Helper()
				wire := matchRecord(t, s, match)
				got, err := c.openReply(route, wire, &aState)
				a.ErrorIs(err, want)
				if want == nil {
					a.Equal(match, got)
				} else {
					a.Zero(got)
					a.NotContains(err.Error(), match.peer.String())
				}
				// Even an authenticated refusal by local policy spends
				// the sequence, without poisoning the next record.
				again, err := c.openReply(route, wire, &owner)
				a.ErrorIs(err, errReplay)
				a.Zero(again)
			}
			// Neither a forged echo of the socket address nor a
			// mistaken owner snapshot can override the mapping.
			wrong := op
			wrong.self = tc.local
			reply(owner, wrong, errAssociation)
			confused := owner
			confused.self = tc.local
			reply(confused, wrong, errAssociation)
			wrong.self = netip.AddrPortFrom(tc.observed.Addr(), tc.observed.Port()+1)
			reply(owner, wrong, errAssociation)
			wrong = op
			wrong.peer = serverAddr
			reply(owner, wrong, errDestination)
			wrong.peer = netip.MustParseAddrPort("127.0.0.1:9000")
			reply(owner, wrong, errDestination)
			wrong.peer = otherAddr
			foreign := owner
			foreign.addresses.broker = netip.AddrPortFrom(serverAddr.Addr(), 3002)
			reply(foreign, wrong, errDestination)
			foreign.addresses = addressPolicy{}
			reply(foreign, wrong, errDestination)
			reply(owner, wrong, nil)
			if tc.permitted {
				reply(owner, op, nil)
				owner.ref, owner.match, owner.peer = op.ref, op.match, op.peer
				owner.addresses = addrPolicy(t, false)
				reply(owner, op, errDestination)
			} else {
				reply(owner, op, errDestination)
			}
			c.close()
			a.Zero(c.ch.observed)
		}
	}
}

func TestMatchChannelBinding(t *testing.T) {
	a := require.New(t)
	limits := testLimits()
	limits.records = 1
	_, c, s := pairRecords(t, limits)
	owner, op := matchState(c, addrPolicy(t, false), clientAddr, otherAddr, roleListen)
	raw := matchRecord(t, s, op)
	for _, change := range []func(*wireRoute){
		func(r *wireRoute) { r.socket++ },
		func(r *wireRoute) { r.remote = netip.AddrPortFrom(r.remote.Addr(), r.remote.Port()+1) },
		func(r *wireRoute) { r.local = otherAddr },
	} {
		bad := c.ch.route
		change(&bad)
		got, err := c.openReply(bad, raw, &owner)
		a.ErrorIs(err, errSource)
		a.Zero(got)
	}
	raw[len(raw)-1] ^= 1
	got, err := c.openReply(c.ch.route, raw, &owner)
	a.ErrorIs(err, errTag)
	a.Zero(got)
	raw[len(raw)-1] ^= 1
	// The last record is still eligible. Retirement erases the
	// channel mapping alongside the key material.
	got, err = c.openReply(c.ch.route, raw, &owner)
	a.NoError(err)
	a.Equal(op, got)
	a.Zero(c.ch.observed)
	a.Nil(c.ch.keys)
	_, err = c.openReply(c.ch.route, raw, &owner)
	a.ErrorIs(err, errClosed)
	_, err = s.openReply(s.ch.route, raw, &owner)
	a.ErrorIs(err, errClosed)
}

func BenchmarkMatchPolicy(b *testing.B) {
	p := addrPolicy(b, true, "192.0.2.0/25", "10.12.34.0/23", "172.16.1.8/30")
	cases := examples()
	assoc := association{
		addresses: p, self: clientAddr, channel: wireID{1}, register: cases[2].op,
	}
	raw, err := cases[7].op.encode(s2C, useReusable)
	require.New(b).NoError(err)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := assoc.check(assoc.channel, raw, s2C); err != nil {
			b.Fatal(err)
		}
	}
}
