package broker

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

func deploymentV3(t testing.TB) peercred.Deployment {
	t.Helper()
	var seed [64]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	d, err := peercred.DeploymentFromSeeds(seed[:32], seed[32:])
	require.New(t).NoError(err)
	t.Cleanup(d.Close)
	return d
}

var (
	clientRouteV3 = v3Route{local: clientAddrV3, remote: serverAddrV3, socket: 1}
	serverRouteV3 = v3Route{local: serverAddrV3, remote: clientAddrV3, socket: 2}
)

func reserveV3(now *clockV3, route v3Route) v3Reservation {
	return v3Reservation{clock: now, route: route, limits: capsV3(), budget: v3SetupBudget}
}

type setupV3 struct {
	now            *clockV3
	cookies        *v3Cookies
	d              peercred.Deployment
	c, s           v3Attempt
	p, b           []byte
	client, server [][]byte
	f, ready       []byte
}

func newSetupV3(t testing.TB) *setupV3 {
	t.Helper()
	d := deploymentV3(t)
	approval := v3Approval{route: clientRouteV3, pin: d.Identity()}
	return testSetupV3(t, d, approval)
}

func testSetupV3(t testing.TB, d peercred.Deployment, approval v3Approval) *setupV3 {
	t.Helper()
	return mappedSetupV3(t, d, approval, approval.route.local)
}

func mappedSetupV3(t testing.TB, d peercred.Deployment, approval v3Approval, observed netip.AddrPort) *setupV3 {
	t.Helper()
	return setupAtV3(t, d, approval, observed, timeV3())
}

func setupAtV3(t testing.TB, d peercred.Deployment, approval v3Approval, observed netip.AddrPort, now *clockV3) *setupV3 {
	t.Helper()
	a := require.New(t)
	r := &v3Cookies{clock: now}
	client, service := approval.route, serverRouteV3
	service.remote = observed
	c, wire, err := beginV3(reserveV3(now, client), approval)
	a.NoError(err)
	a.Len(wire, 1)
	channel, err := randomIDV3()
	a.NoError(err)
	s, err := awaitV3(reserveV3(now, service), packetV3(t, wire[0]).id, channel, r, d.Broker())
	a.NoError(err)
	x := &setupV3{now: now, cookies: r, d: d, c: c, s: s, p: wire[0]}
	t.Cleanup(x.close)
	return x
}

func (x *setupV3) close() {
	x.c.close()
	x.s.close()
	x.cookies.close()
}

func deliverV3(t testing.TB, to v3Attempt, flight [][]byte) (v3Result, error) {
	t.Helper()
	for i := len(flight) - 1; i >= 0; i-- {
		out, err := to.feed(to.state.route, flight[i])
		if err != nil || i == 0 {
			return out, err
		}
		require.New(t).Zero(out)
	}
	t.Fatal("missing flight")
	return v3Result{}, nil
}

func (x *setupV3) toClientHello(t testing.TB) {
	t.Helper()
	a := require.New(t)
	b, err := x.cookies.issue(x.s.state.route.remote, x.p)
	a.NoError(err)
	x.b = b
	out, err := x.c.feed(x.c.state.route, b)
	a.NoError(err)
	a.Len(out.wire, 2)
	x.client = out.wire
}

func (x *setupV3) toServerHello(t testing.TB) {
	t.Helper()
	x.toClientHello(t)
	out, err := deliverV3(t, x.s, x.client)
	a := require.New(t)
	a.NoError(err)
	a.Len(out.wire, 7)
	x.server = out.wire
}

func (x *setupV3) toConfirm(t testing.TB) {
	t.Helper()
	x.toServerHello(t)
	out, err := deliverV3(t, x.c, x.server)
	a := require.New(t)
	a.NoError(err)
	a.Len(out.wire, 1)
	x.f = out.wire[0]
}

func (x *setupV3) issueReady(t testing.TB) {
	t.Helper()
	out, err := x.s.feed(x.s.state.route, x.f)
	a := require.New(t)
	a.NoError(err)
	a.Len(out.wire, 1)
	x.ready = out.wire[0]
}

func (x *setupV3) complete(t testing.TB) {
	t.Helper()
	x.toConfirm(t)
	x.issueReady(t)
	out, err := x.c.feed(x.c.state.route, x.ready)
	a := require.New(t)
	a.NoError(err)
	a.Zero(out)
}

func checkDisposedV3(t testing.TB, attempt v3Attempt) {
	t.Helper()
	a := require.New(t)
	s := attempt.state
	a.Zero(s.expect)
	a.Nil(s.clientKey)
	a.Nil(s.pending)
	a.Nil(s.flight)
	a.Nil(s.client)
	a.Zero(s.in)
	a.Nil(s.cookies)
	a.Zero(s.approval)
	a.Zero(s.signer)
	out, err := attempt.retry()
	a.ErrorIs(err, errV3Closed)
	a.Nil(out)
}

func TestV3HybridSetup(t *testing.T) {
	a := require.New(t)
	x, y := newSetupV3(t), newSetupV3(t)
	a.NotEqual(x.p, y.p)
	a.NotEqual(x.c.state.client[17:49], y.c.state.client[17:49])
	a.NotEqual(x.c.state.client[49:], y.c.state.client[49:])
	x.complete(t)
	y.complete(t)
	a.NotEqual(x.s.state.channel, y.s.state.channel)
	a.NotEqual(x.server[0][43:75], y.server[0][43:75])
	a.NotEqual(x.c.state.pending.keys, y.c.state.pending.keys)
	for _, p := range []*v3Setup{x.c.state, x.s.state} {
		a.Equal(v3Complete, p.expect)
		a.Zero(p.in)
		a.Equal(x.s.state.channel, p.channel)
		a.NotZero(p.channel)
		a.Nil(p.clientKey)
		a.Nil(p.client)
		a.Nil(p.cookies)
		a.Zero(p.signer)
		a.Nil(p.pending.ready)
		a.Equal(x.c.state.pending.keys, p.pending.keys)
		a.NotEqual(p.pending.keys.c2s, p.pending.keys.s2c)
		a.Equal(x.f, p.pending.f[:])
		a.Equal(x.now.Now(), p.timeZero)
		a.Equal(capsV3(), p.limits)
		for _, item := range []any{p, p.pending, p.pending.keys, p.pending.keys.c2s, x.c, x.s, x.cookies} {
			a.Equal("[redacted]", fmt.Sprintf("%#v", item))
			b, err := json.Marshal(item)
			a.NoError(err)
			a.Equal(`"[redacted]"`, string(b))
		}
	}
	a.Equal(x.d.Identity(), x.c.state.peer)
	a.Equal(x.c.state.channel, x.s.state.channel)
	a.Nil(x.c.state.flight)
	c, s := x.c.state.pending.keys, x.s.state.pending.keys
	x.close()
	a.Zero(*c)
	a.Zero(*s)
	checkDisposedV3(t, x.c)
	checkDisposedV3(t, x.s)
}

func TestV3TrustBeforeConfirmation(t *testing.T) {
	d := deploymentV3(t)
	id := d.Identity()
	a := require.New(t)
	fp, err := id.DeploymentFingerprint()
	a.NoError(err)
	other, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{6}, 32), bytes.Repeat([]byte{5}, 32))
	a.NoError(err)
	t.Cleanup(other.Close)
	for _, tc := range []struct {
		name        string
		pin         attest.PublicIdentity
		constraint  [32]byte
		constrained bool
		want        error
	}{
		{"unknown", attest.PublicIdentity{}, [32]byte{}, false, errV3Candidate},
		{"matching imported digest alone", attest.PublicIdentity{}, fp, true, errV3Candidate},
		{"changed digest", id, [32]byte{}, true, errV3Trust},
		{"unknown with changed digest", attest.PublicIdentity{}, [32]byte{}, true, errV3Trust},
		{"wrong full pin", other.Identity(), fp, true, errV3Trust},
		{"approved", id, fp, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			approval := v3Approval{route: clientRouteV3, pin: tc.pin, constraint: tc.constraint, constrained: tc.constrained}
			x := testSetupV3(t, d, approval)
			x.toServerHello(t)
			out, err := deliverV3(t, x.c, x.server)
			a.ErrorIs(err, tc.want)
			if tc.want == nil {
				a.Len(out.wire, 1)
				a.Zero(out.candidate)
				return
			}
			a.Nil(out.wire)
			if errors.Is(tc.want, errV3Candidate) {
				a.Equal(id, out.candidate)
			} else {
				a.Zero(out.candidate)
			}
			checkDisposedV3(t, x.c)
			a.Equal(v3Confirm, x.s.state.expect)
		})
	}
}

func TestV3DeadlineVaryingReady(t *testing.T) {
	for _, limit := range []v3Limits{
		{age: 3, idle: 30, records: 3, bytes: 128},
		{age: 100, idle: 3, records: 3, bytes: 128},
	} {
		for _, delay := range []time.Duration{3*time.Second - 1, 3 * time.Second, 3*time.Second + 1} {
			t.Run(fmt.Sprint(limit, delay), func(t *testing.T) {
				a := require.New(t)
				x := newSetupV3(t)
				x.s.state.limits = limit
				x.toConfirm(t)
				origin := x.now.Now()
				x.now.move(time.Second)
				f, err := x.c.retry()
				a.NoError(err)
				a.Equal(x.f, f[0])
				x.issueReady(t)
				a.Equal(origin.Add(time.Second), x.s.state.timeZero)
				x.now.move(delay - time.Second)
				out, err := x.c.feed(clientRouteV3, x.ready)
				a.Zero(out)
				if delay >= 3*time.Second {
					a.ErrorIs(err, errV3Expired)
					checkDisposedV3(t, x.c)
				} else {
					a.NoError(err)
					a.Equal(limit, x.c.state.limits)
					a.Equal(origin, x.c.state.timeZero)
					_, err = x.c.feed(clientRouteV3, x.ready)
					a.ErrorIs(err, errV3Flight)
					a.Equal(origin, x.c.state.timeZero)
				}
				x.now.move(4*time.Second - delay)
				out, err = x.s.feed(serverRouteV3, x.f)
				a.ErrorIs(err, errV3Expired)
				a.Zero(out)
				checkDisposedV3(t, x.s)
			})
		}
	}
}
