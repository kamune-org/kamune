package broker

import (
	"bytes"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

func TestFlightCacheAndBudget(t *testing.T) {
	a := require.New(t)
	x := newSetup(t)
	check := func(owner setupAttempt, first [][]byte) {
		t.Helper()
		before := owner.state.start
		alias := owner
		copy1, err := alias.retry()
		a.NoError(err)
		a.Equal(first, copy1)
		copy1[0][0] ^= 1
		last, err := owner.retry()
		a.NoError(err)
		a.Equal(first, last)
		again, err := alias.retry()
		a.ErrorIs(err, errRetries)
		a.Nil(again)
		a.Equal(before, owner.state.start)
	}
	check(x.c, [][]byte{x.p})
	x.toClientHello(t)
	check(x.c, x.client)
	x.now.move(time.Second)
	b, err := x.cookies.issue(clientAddr, x.p)
	a.NoError(err)
	a.NotEqual(x.b, b)
	out, err := x.c.feed(clientRoute, b)
	a.ErrorIs(err, errFlight)
	a.Zero(out)
	a.Equal(x.b, x.c.state.in.challenge.b[:])
	out, err = deliver(t, x.s, x.client)
	a.NoError(err)
	x.server = out.wire
	check(x.s, x.server)
	// Repeated pieces cannot trigger new signing or displace the cache.
	x.d.Close()
	for _, piece := range x.client {
		out, err = x.s.feed(serverRoute, piece)
		a.ErrorIs(err, errFlight)
		a.Zero(out)
	}
	out, err = deliver(t, x.c, x.server)
	a.NoError(err)
	x.f = out.wire[0]
	check(x.c, out.wire)
	x.issueReady(t)
	bad := bytes.Clone(x.f)
	bad[85] ^= 1
	out, err = x.s.feed(serverRoute, bad)
	a.ErrorIs(err, errFlight)
	a.Zero(out)
	start := x.s.state.timeZero
	for range 2 {
		x.now.move(time.Second)
		out, err = x.s.feed(serverRoute, x.f)
		a.NoError(err)
		a.Equal([][]byte{x.ready}, out.wire)
		a.Equal(start, x.s.state.timeZero)
		out.wire[0][25] ^= 1
	}
	out, err = x.s.feed(serverRoute, x.f)
	a.ErrorIs(err, errRetries)
	a.Zero(out)
	out, err = x.c.feed(clientRoute, x.ready)
	a.NoError(err)
	a.Zero(out)
}

func TestRacingAliases(t *testing.T) {
	a := require.New(t)
	x := newSetup(t)
	x.toClientHello(t)
	// Only the first complete assembly can advance. Identical F alone
	// may recover Ready, always with exactly the original bytes.
	race := func(to setupAttempt, flight [][]byte, n int) [][]byte {
		t.Helper()
		for i := 1; i < len(flight); i++ {
			out, err := to.feed(to.state.route, flight[i])
			a.NoError(err)
			a.Zero(out)
		}
		type result struct {
			out setupResult
			err error
		}
		results := make(chan result, 16)
		var wg sync.WaitGroup
		for range cap(results) {
			alias := to
			wg.Go(func() {
				out, err := alias.feed(alias.state.route, flight[0])
				results <- result{out, err}
			})
		}
		wg.Wait()
		close(results)
		var sent [][]byte
		for got := range results {
			if got.err != nil {
				a.Zero(got.out)
				continue
			}
			if sent != nil {
				a.Equal(sent, got.out.wire)
			}
			sent = got.out.wire
			n--
		}
		a.Zero(n)
		return sent
	}
	s := race(x.s, x.client, 1)
	f := race(x.c, s, 1)
	ready := race(x.s, f, 3)
	a.Nil(race(x.c, ready, 1))
	a.Equal(x.s.state.pending.keys, x.c.state.pending.keys)
	_, err := x.s.state.pending.seal(f[0], x.s.state.channel, testLimits())
	a.ErrorIs(err, errClosed)
	_, _, err = x.c.state.pending.open(testPacket(t, ready[0]), testLimits())
	a.ErrorIs(err, errClosed)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(x.close)
		wg.Go(func() { _, _ = x.c.retry() })
		wg.Go(func() { _, _ = x.s.feed(serverRoute, f[0]) })
	}
	wg.Wait()
	checkDisposed(t, x.c)
	checkDisposed(t, x.s)
}

func TestSetupDeadlineAndRoute(t *testing.T) {
	for _, deadline := range []time.Duration{-1, 0, 1} {
		t.Run(deadline.String(), func(t *testing.T) {
			a := require.New(t)
			x := newSetup(t)
			x.toClientHello(t)
			wrong := testPacket(t, x.client[0])
			for _, route := range []wireRoute{
				{local: serverAddr, remote: clientAddr, socket: 3},
				{local: otherAddr, remote: clientAddr, socket: 2},
				{local: serverAddr, remote: otherAddr, socket: 2},
			} {
				out, err := x.s.feed(route, wrong.raw)
				a.ErrorIs(err, errSource)
				a.Zero(out)
				a.Nil(x.s.state.in.body)
			}
			out, err := x.s.feed(serverRoute, x.client[0])
			a.NoError(err)
			a.Zero(out)
			x.now.move(9 * time.Second)
			for range 5 {
				out, err = x.s.feed(serverRoute, x.client[0])
				a.NoError(err)
				a.Zero(out)
			}
			x.now.move(time.Second + deadline)
			out, err = x.s.feed(serverRoute, x.client[1])
			if deadline < 0 {
				a.NoError(err)
				a.Len(out.wire, 7)
				x.now.move(1)
				_, err = x.s.retry()
			} else {
				a.Zero(out)
			}
			a.ErrorIs(err, errExpired)
			checkDisposed(t, x.s)
			_, err = x.c.retry()
			a.ErrorIs(err, errExpired)
			checkDisposed(t, x.c)
		})
	}
}

type advancing struct {
	instant time.Time
	step    time.Duration
}

func (c *advancing) Now() time.Time {
	now := c.instant
	c.instant = c.instant.Add(c.step)
	return now
}

func TestExpiryDuringWork(t *testing.T) {
	a := require.New(t)
	x := newSetup(t)
	x.toClientHello(t)
	_, err := x.s.feed(serverRoute, x.client[0])
	a.NoError(err)
	x.s.state.clock = &advancing{x.now.Now(), setupBudget}
	out, err := x.s.feed(serverRoute, x.client[1])
	a.ErrorIs(err, errExpired)
	a.Zero(out)
	checkDisposed(t, x.s)
	y := newSetup(t)
	y.toConfirm(t)
	keys := y.s.state.pending.keys
	key := y.s.state.pending.ready
	y.s.state.clock = &advancing{y.now.Now(), setupBudget}
	out, err = y.s.feed(serverRoute, y.f)
	a.ErrorIs(err, errExpired)
	a.Zero(out)
	a.Zero(*keys)
	a.Zero(*key)
	checkDisposed(t, y.s)
	y.now.move(-1)
	_, err = y.c.retry()
	a.ErrorIs(err, errExpired)
	checkDisposed(t, y.c)
}

func TestLimitsAndInvalidReservations(t *testing.T) {
	a := require.New(t)
	huge := channelLimits{math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64}
	for _, v := range []channelLimits{{0, 1, 2, 3}, {1, 0, 2, 3}, {1, 2, 0, 3}, {1, 2, 3, 0}, huge} {
		x := newSetup(t)
		x.toConfirm(t)
		// Construct authenticated limits explicitly in this test only.
		raw, err := x.s.state.pending.seal(x.f, x.s.state.channel, v)
		a.NoError(err)
		out, err := x.c.feed(clientRoute, raw)
		a.Zero(out)
		if v == huge {
			a.NoError(err)
			a.Equal(testLimits(), x.c.state.limits)
		} else {
			a.ErrorIs(err, errLimit)
			checkDisposed(t, x.c)
		}
	}
	now := newTestClock()
	r := reserve(now, clientRoute)
	_, _, err := begin(r, setupApproval{route: serverRoute})
	a.ErrorIs(err, errTrust)
	for _, d := range []time.Duration{0, -1, setupBudget + 1} {
		r.budget = d
		_, err = r.reserve()
		a.ErrorIs(err, errClock)
	}
	r.budget = time.Second
	r.route.socket = 0
	_, err = r.reserve()
	a.ErrorIs(err, errSource)
	x := newSetup(t)
	_, err = await(reserve(now, serverRoute), x.c.state.id, wireID{}, x.cookies, x.d.Broker())
	a.ErrorIs(err, errFlight)
}

func TestSetupWrongContextAndCredentials(t *testing.T) {
	t.Run("closed signer", func(t *testing.T) {
		a := require.New(t)
		x := newSetup(t)
		x.toClientHello(t)
		x.d.Close()
		// Closing preserves the public identity but disables signing.
		out, err := deliver(t, x.s, x.client)
		a.ErrorIs(err, errProof)
		a.Zero(out)
		checkDisposed(t, x.s)
	})
	t.Run("missing identity", func(t *testing.T) {
		a := require.New(t)
		x := newSetup(t)
		x.toClientHello(t)
		x.s.state.signer = peercred.BrokerSigner{}
		out, err := deliver(t, x.s, x.client)
		a.ErrorIs(err, errIdentity)
		a.Zero(out)
		checkDisposed(t, x.s)
	})
	t.Run("malformed KEM key after valid commitment", func(t *testing.T) {
		a := require.New(t)
		x := newSetup(t)
		s := x.c.state
		// Non-canonical ML-KEM public key encoding.
		copy(s.client[49:52], []byte{255, 255, 255})
		s.in.challenge.p = encodeProbe(s.id, commitment(s.client))
		x.p = s.in.challenge.p[:]
		x.toClientHello(t)
		out, err := deliver(t, x.s, x.client)
		a.ErrorIs(err, errExchange)
		a.Zero(out)
		checkDisposed(t, x.s)
	})
	for _, test := range []string{"relay role", "wrong probe", "wrong cookie", "stale hello", "wrong checkpoint"} {
		t.Run(test, func(t *testing.T) {
			a := require.New(t)
			x := newSetup(t)
			x.toServerHello(t)
			h := x.c.state.in.challenge
			s := logical(x.server, 26)
			c := bytes.Clone(x.c.state.client)
			prefix := s[:3155]
			switch test {
			case "wrong probe":
				h.p[23] ^= 1
			case "wrong cookie":
				h.b[24] ^= 1
			case "stale hello":
				c[17] ^= 1
			case "wrong checkpoint":
				prefix = s[:3154]
			}
			t0 := h.transcript(c, prefix, nil)
			var proof []byte
			var err error
			if test == "relay role" {
				proof, err = x.d.Relay().SignRelay(t0)
			} else {
				proof, err = x.d.Broker().SignBroker(t0)
			}
			a.NoError(err)
			copy(s[3155:6528], proof)
			bad, err := h.fragments(kindServer, s)
			a.NoError(err)
			out, err := deliver(t, x.c, bad)
			a.ErrorIs(err, errProof)
			a.Zero(out)
			checkDisposed(t, x.c)
		})
	}
}

func TestLateConfirmation(t *testing.T) {
	a := require.New(t)
	x := newSetup(t)
	x.toConfirm(t)
	x.now.move(setupBudget)
	keys := x.s.state.pending.keys
	ready := x.s.state.pending.ready
	out, err := x.s.feed(serverRoute, x.f)
	a.ErrorIs(err, errExpired)
	a.Zero(out)
	a.Zero(*keys)
	a.Zero(*ready)
	checkDisposed(t, x.s)
}

func BenchmarkBrokerSetup(b *testing.B) {
	d := testDeployment(b)
	now := newTestClock()
	r := &cookieKeys{clock: now}
	defer r.close()
	approval := setupApproval{route: clientRoute, pin: d.Identity()}
	b.SetBytes(8614)
	b.ReportAllocs()
	for b.Loop() {
		c, probe, err := begin(reserve(now, clientRoute), approval)
		if err != nil {
			b.Fatal(err)
		}
		challenge, err := r.issue(clientAddr, probe[0])
		if err != nil {
			b.Fatal(err)
		}
		client, err := c.feed(clientRoute, challenge)
		if err != nil {
			b.Fatal(err)
		}
		channel, err := randomID()
		if err != nil {
			b.Fatal(err)
		}
		s, err := await(reserve(now, serverRoute), c.state.id, channel, r, d.Broker())
		if err != nil {
			b.Fatal(err)
		}
		var server, f setupResult
		for _, raw := range client.wire {
			server, err = s.feed(serverRoute, raw)
			if err != nil {
				b.Fatal(err)
			}
		}
		for _, raw := range server.wire {
			f, err = c.feed(clientRoute, raw)
			if err != nil {
				b.Fatal(err)
			}
		}
		ready, err := s.feed(serverRoute, f.wire[0])
		if err != nil {
			b.Fatal(err)
		}
		_, err = c.feed(clientRoute, ready.wire[0])
		if err != nil {
			b.Fatal(err)
		}
		c.close()
		s.close()
	}
}

func BenchmarkReassembly(b *testing.B) {
	_, r, h, c, s := wire(b)
	for _, tc := range []struct {
		name   string
		flight [][]byte
		kind   byte
		route  wireRoute
		size   int64
	}{
		{"client", c, 3, serverRoute, 1265},
		{"broker", s, 4, clientRoute, 6592},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(tc.size)
			b.ReportAllocs()
			for b.Loop() {
				buf := assembly{source: tc.route.remote, id: h.id(), kind: tc.kind}
				for i, raw := range tc.flight {
					p, err := parse(raw)
					if err != nil {
						b.Fatal(err)
					}
					done, err := buf.add(tc.route.remote, p, r)
					if err != nil || done != (i == len(tc.flight)-1) {
						b.Fatal("invalid assembly")
					}
				}
			}
		})
	}
}
