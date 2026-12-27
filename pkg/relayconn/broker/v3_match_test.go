package broker

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

// The observed mapping belongs to the authenticated transcript. Use a
// different client socket and make the simulated broker see the NAT.
func mappedRecordsV3(t testing.TB, route v3Route, observed netip.AddrPort) (v3Records, v3Records) {
	t.Helper()
	return recordsAtV3(t, route, observed, timeV3())
}

func recordsAtV3(t testing.TB, route v3Route, observed netip.AddrPort, now *clockV3) (v3Records, v3Records) {
	t.Helper()
	a := require.New(t)
	d := deploymentV3(t)
	x := setupAtV3(t, d, v3Approval{route: route, pin: d.Identity()}, observed, now)
	x.toConfirm(t)
	pending := x.c.state.pending
	a.Equal(observed, readAddressV3(pending.observed[:]))
	_, err := takeRecordsV3(x.c)
	a.ErrorIs(err, errV3Flight)
	x.issueReady(t)
	_, err = x.c.feed(route, x.ready)
	a.NoError(err)
	client, err := takeRecordsV3(x.c)
	a.NoError(err)
	a.Zero(pending.observed)
	server, err := takeRecordsV3(x.s)
	a.NoError(err)
	t.Cleanup(client.close)
	t.Cleanup(server.close)
	return client, server
}

func matchStateV3(c v3Records, p v3AddressPolicy, self, peer netip.AddrPort, role byte) (v3Association, v3Operation) {
	examples := examplesV3()
	reg, m := examples[2].op, examples[7].op
	reg.role, m.role = role, role
	m.self, m.peer = self, peer
	return v3Association{
		register: reg, current: reg, self: self, channel: c.ch.id, addresses: p,
	}, m
}

func matchRecordV3(t testing.TB, s v3Records, m v3Operation) []byte {
	t.Helper()
	raw, err := m.encode(v3S2C, v3Reuse)
	require.New(t).NoError(err)
	return sealV3(t, s, raw)
}

func TestV3MatchObservedMapping(t *testing.T) {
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
		for _, role := range []byte{v3Listen, v3Dial} {
			route := clientRouteV3
			route.local = tc.local
			c, s := mappedRecordsV3(t, route, tc.observed)
			p := addrPolicyV3(t, tc.allow)
			owner, op := matchStateV3(c, p, tc.observed, privatePeer, role)
			reply := func(aState v3Association, match v3Operation, want error) {
				t.Helper()
				wire := matchRecordV3(t, s, match)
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
				a.ErrorIs(err, errV3Replay)
				a.Zero(again)
			}
			// Neither a forged echo of the socket address nor a
			// mistaken owner snapshot can override the mapping.
			wrong := op
			wrong.self = tc.local
			reply(owner, wrong, errV3Association)
			confused := owner
			confused.self = tc.local
			reply(confused, wrong, errV3Association)
			wrong.self = netip.AddrPortFrom(tc.observed.Addr(), tc.observed.Port()+1)
			reply(owner, wrong, errV3Association)
			wrong = op
			wrong.peer = serverAddrV3
			reply(owner, wrong, errV3Destination)
			wrong.peer = netip.MustParseAddrPort("127.0.0.1:9000")
			reply(owner, wrong, errV3Destination)
			wrong.peer = otherAddrV3
			foreign := owner
			foreign.addresses.broker = netip.AddrPortFrom(serverAddrV3.Addr(), 3002)
			reply(foreign, wrong, errV3Destination)
			foreign.addresses = v3AddressPolicy{}
			reply(foreign, wrong, errV3Destination)
			reply(owner, wrong, nil)
			if tc.permitted {
				reply(owner, op, nil)
				owner.ref, owner.match, owner.peer = op.ref, op.match, op.peer
				owner.addresses = addrPolicyV3(t, false)
				reply(owner, op, errV3Destination)
			} else {
				reply(owner, op, errV3Destination)
			}
			c.close()
			a.Zero(c.ch.observed)
		}
	}
}

func TestV3MatchChannelBinding(t *testing.T) {
	a := require.New(t)
	limits := capsV3()
	limits.records = 1
	_, c, s := pairRecordsV3(t, limits)
	owner, op := matchStateV3(c, addrPolicyV3(t, false), clientAddrV3, otherAddrV3, v3Listen)
	raw := matchRecordV3(t, s, op)
	for _, change := range []func(*v3Route){
		func(r *v3Route) { r.socket++ },
		func(r *v3Route) { r.remote = netip.AddrPortFrom(r.remote.Addr(), r.remote.Port()+1) },
		func(r *v3Route) { r.local = otherAddrV3 },
	} {
		bad := c.ch.route
		change(&bad)
		got, err := c.openReply(bad, raw, &owner)
		a.ErrorIs(err, errV3Source)
		a.Zero(got)
	}
	raw[len(raw)-1] ^= 1
	got, err := c.openReply(c.ch.route, raw, &owner)
	a.ErrorIs(err, errV3Tag)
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
	a.ErrorIs(err, errV3Closed)
	_, err = s.openReply(s.ch.route, raw, &owner)
	a.ErrorIs(err, errV3Closed)
}

func BenchmarkV3MatchPolicy(b *testing.B) {
	p := addrPolicyV3(b, true, "192.0.2.0/25", "10.12.34.0/23", "172.16.1.8/30")
	cases := examplesV3()
	assoc := v3Association{
		addresses: p, self: clientAddrV3, channel: v3ID{1}, register: cases[2].op,
	}
	raw, err := cases[7].op.encode(v3S2C, v3Reuse)
	require.New(b).NoError(err)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := assoc.check(assoc.channel, raw, v3S2C); err != nil {
			b.Fatal(err)
		}
	}
}
