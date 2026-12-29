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

func testDeployment(t testing.TB) peercred.Deployment {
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
	clientRoute = wireRoute{local: clientAddr, remote: serverAddr, socket: 1}
	serverRoute = wireRoute{local: serverAddr, remote: clientAddr, socket: 2}
)

func reserve(now *testClock, route wireRoute) setupReservation {
	return setupReservation{clock: now, route: route, limits: testLimits(), budget: setupBudget}
}

type setupFixture struct {
	now            *testClock
	cookies        *cookieKeys
	d              peercred.Deployment
	c, s           setupAttempt
	p, b           []byte
	client, server [][]byte
	f, ready       []byte
}

func newSetup(t testing.TB) *setupFixture {
	t.Helper()
	d := testDeployment(t)
	approval := setupApproval{route: clientRoute, pin: d.Identity()}
	return testSetup(t, d, approval)
}

func testSetup(t testing.TB, d peercred.Deployment, approval setupApproval) *setupFixture {
	t.Helper()
	return mappedSetup(t, d, approval, approval.route.local)
}

func mappedSetup(t testing.TB, d peercred.Deployment, approval setupApproval, observed netip.AddrPort) *setupFixture {
	t.Helper()
	return setupAt(t, d, approval, observed, newTestClock())
}

func setupAt(t testing.TB, d peercred.Deployment, approval setupApproval, observed netip.AddrPort, now *testClock) *setupFixture {
	t.Helper()
	a := require.New(t)
	r := &cookieKeys{clock: now}
	client, service := approval.route, serverRoute
	service.remote = observed
	c, wire, err := begin(reserve(now, client), approval)
	a.NoError(err)
	a.Len(wire, 1)
	channel, err := randomID()
	a.NoError(err)
	s, err := await(reserve(now, service), testPacket(t, wire[0]).id, channel, r, d.Broker())
	a.NoError(err)
	x := &setupFixture{now: now, cookies: r, d: d, c: c, s: s, p: wire[0]}
	t.Cleanup(x.close)
	return x
}

func (x *setupFixture) close() {
	x.c.close()
	x.s.close()
	x.cookies.close()
}

func deliver(t testing.TB, to setupAttempt, flight [][]byte) (setupResult, error) {
	t.Helper()
	for i := len(flight) - 1; i >= 0; i-- {
		out, err := to.feed(to.state.route, flight[i])
		if err != nil || i == 0 {
			return out, err
		}
		require.New(t).Zero(out)
	}
	t.Fatal("missing flight")
	return setupResult{}, nil
}

func (x *setupFixture) toClientHello(t testing.TB) {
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

func (x *setupFixture) toServerHello(t testing.TB) {
	t.Helper()
	x.toClientHello(t)
	out, err := deliver(t, x.s, x.client)
	a := require.New(t)
	a.NoError(err)
	a.Len(out.wire, 7)
	x.server = out.wire
}

func (x *setupFixture) toConfirm(t testing.TB) {
	t.Helper()
	x.toServerHello(t)
	out, err := deliver(t, x.c, x.server)
	a := require.New(t)
	a.NoError(err)
	a.Len(out.wire, 1)
	x.f = out.wire[0]
}

func (x *setupFixture) issueReady(t testing.TB) {
	t.Helper()
	out, err := x.s.feed(x.s.state.route, x.f)
	a := require.New(t)
	a.NoError(err)
	a.Len(out.wire, 1)
	x.ready = out.wire[0]
}

func (x *setupFixture) complete(t testing.TB) {
	t.Helper()
	x.toConfirm(t)
	x.issueReady(t)
	out, err := x.c.feed(x.c.state.route, x.ready)
	a := require.New(t)
	a.NoError(err)
	a.Zero(out)
}

func checkDisposed(t testing.TB, attempt setupAttempt) {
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
	a.ErrorIs(err, errClosed)
	a.Nil(out)
}

func TestHybridSetup(t *testing.T) {
	a := require.New(t)
	x, y := newSetup(t), newSetup(t)
	a.NotEqual(x.p, y.p)
	a.NotEqual(x.c.state.client[17:49], y.c.state.client[17:49])
	a.NotEqual(x.c.state.client[49:], y.c.state.client[49:])
	x.complete(t)
	y.complete(t)
	a.NotEqual(x.s.state.channel, y.s.state.channel)
	a.NotEqual(x.server[0][43:75], y.server[0][43:75])
	a.NotEqual(x.c.state.pending.keys, y.c.state.pending.keys)
	for _, p := range []*channelSetup{x.c.state, x.s.state} {
		a.Equal(complete, p.expect)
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
		a.Equal(testLimits(), p.limits)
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
	checkDisposed(t, x.c)
	checkDisposed(t, x.s)
}

func TestTrustBeforeConfirmation(t *testing.T) {
	d := testDeployment(t)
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
		{"unknown", attest.PublicIdentity{}, [32]byte{}, false, errCandidate},
		{"matching imported digest alone", attest.PublicIdentity{}, fp, true, errCandidate},
		{"changed digest", id, [32]byte{}, true, errTrust},
		{"unknown with changed digest", attest.PublicIdentity{}, [32]byte{}, true, errTrust},
		{"wrong full pin", other.Identity(), fp, true, errTrust},
		{"approved", id, fp, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			approval := setupApproval{route: clientRoute, pin: tc.pin, constraint: tc.constraint, constrained: tc.constrained}
			x := testSetup(t, d, approval)
			x.toServerHello(t)
			out, err := deliver(t, x.c, x.server)
			a.ErrorIs(err, tc.want)
			if tc.want == nil {
				a.Len(out.wire, 1)
				a.Zero(out.candidate)
				return
			}
			a.Nil(out.wire)
			if errors.Is(tc.want, errCandidate) {
				a.Equal(id, out.candidate)
			} else {
				a.Zero(out.candidate)
			}
			checkDisposed(t, x.c)
			a.Equal(kindConfirm, x.s.state.expect)
		})
	}
}

func TestDeadlineVaryingReady(t *testing.T) {
	for _, limit := range []channelLimits{
		{age: 3, idle: 30, records: 3, bytes: 128},
		{age: 100, idle: 3, records: 3, bytes: 128},
	} {
		for _, delay := range []time.Duration{3*time.Second - 1, 3 * time.Second, 3*time.Second + 1} {
			t.Run(fmt.Sprint(limit, delay), func(t *testing.T) {
				a := require.New(t)
				x := newSetup(t)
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
				out, err := x.c.feed(clientRoute, x.ready)
				a.Zero(out)
				if delay >= 3*time.Second {
					a.ErrorIs(err, errExpired)
					checkDisposed(t, x.c)
				} else {
					a.NoError(err)
					a.Equal(limit, x.c.state.limits)
					a.Equal(origin, x.c.state.timeZero)
					_, err = x.c.feed(clientRoute, x.ready)
					a.ErrorIs(err, errFlight)
					a.Equal(origin, x.c.state.timeZero)
				}
				x.now.move(4*time.Second - delay)
				out, err = x.s.feed(serverRoute, x.f)
				a.ErrorIs(err, errExpired)
				a.Zero(out)
				checkDisposed(t, x.s)
			})
		}
	}
}
