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

func TestV3FlightCacheAndBudget(t *testing.T) {
	a := require.New(t)
	x := newSetupV3(t)
	check := func(owner v3Attempt, first [][]byte) {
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
		a.ErrorIs(err, errV3Retries)
		a.Nil(again)
		a.Equal(before, owner.state.start)
	}
	check(x.c, [][]byte{x.p})
	x.toClientHello(t)
	check(x.c, x.client)
	x.now.move(time.Second)
	b, err := x.cookies.issue(clientAddrV3, x.p)
	a.NoError(err)
	a.NotEqual(x.b, b)
	out, err := x.c.feed(clientRouteV3, b)
	a.ErrorIs(err, errV3Flight)
	a.Zero(out)
	a.Equal(x.b, x.c.state.in.challenge.b[:])
	out, err = deliverV3(t, x.s, x.client)
	a.NoError(err)
	x.server = out.wire
	check(x.s, x.server)
	// Repeated pieces cannot trigger new signing or displace the cache.
	x.d.Close()
	for _, piece := range x.client {
		out, err = x.s.feed(serverRouteV3, piece)
		a.ErrorIs(err, errV3Flight)
		a.Zero(out)
	}
	out, err = deliverV3(t, x.c, x.server)
	a.NoError(err)
	x.f = out.wire[0]
	check(x.c, out.wire)
	x.issueReady(t)
	bad := bytes.Clone(x.f)
	bad[85] ^= 1
	out, err = x.s.feed(serverRouteV3, bad)
	a.ErrorIs(err, errV3Flight)
	a.Zero(out)
	start := x.s.state.timeZero
	for range 2 {
		x.now.move(time.Second)
		out, err = x.s.feed(serverRouteV3, x.f)
		a.NoError(err)
		a.Equal([][]byte{x.ready}, out.wire)
		a.Equal(start, x.s.state.timeZero)
		out.wire[0][25] ^= 1
	}
	out, err = x.s.feed(serverRouteV3, x.f)
	a.ErrorIs(err, errV3Retries)
	a.Zero(out)
	out, err = x.c.feed(clientRouteV3, x.ready)
	a.NoError(err)
	a.Zero(out)
}

func TestV3RacingAliases(t *testing.T) {
	a := require.New(t)
	x := newSetupV3(t)
	x.toClientHello(t)
	// Only the first complete assembly can advance. Identical F alone
	// may recover Ready, always with exactly the original bytes.
	race := func(to v3Attempt, flight [][]byte, n int) [][]byte {
		t.Helper()
		for i := 1; i < len(flight); i++ {
			out, err := to.feed(to.state.route, flight[i])
			a.NoError(err)
			a.Zero(out)
		}
		type result struct {
			out v3Result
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
	_, err := x.s.state.pending.seal(f[0], x.s.state.channel, capsV3())
	a.ErrorIs(err, errV3Closed)
	_, _, err = x.c.state.pending.open(packetV3(t, ready[0]), capsV3())
	a.ErrorIs(err, errV3Closed)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(x.close)
		wg.Go(func() { _, _ = x.c.retry() })
		wg.Go(func() { _, _ = x.s.feed(serverRouteV3, f[0]) })
	}
	wg.Wait()
	checkDisposedV3(t, x.c)
	checkDisposedV3(t, x.s)
}

func TestV3SetupDeadlineAndRoute(t *testing.T) {
	for _, deadline := range []time.Duration{-1, 0, 1} {
		t.Run(deadline.String(), func(t *testing.T) {
			a := require.New(t)
			x := newSetupV3(t)
			x.toClientHello(t)
			wrong := packetV3(t, x.client[0])
			for _, route := range []v3Route{
				{local: serverAddrV3, remote: clientAddrV3, socket: 3},
				{local: otherAddrV3, remote: clientAddrV3, socket: 2},
				{local: serverAddrV3, remote: otherAddrV3, socket: 2},
			} {
				out, err := x.s.feed(route, wrong.raw)
				a.ErrorIs(err, errV3Source)
				a.Zero(out)
				a.Nil(x.s.state.in.body)
			}
			out, err := x.s.feed(serverRouteV3, x.client[0])
			a.NoError(err)
			a.Zero(out)
			x.now.move(9 * time.Second)
			for range 5 {
				out, err = x.s.feed(serverRouteV3, x.client[0])
				a.NoError(err)
				a.Zero(out)
			}
			x.now.move(time.Second + deadline)
			out, err = x.s.feed(serverRouteV3, x.client[1])
			if deadline < 0 {
				a.NoError(err)
				a.Len(out.wire, 7)
				x.now.move(1)
				_, err = x.s.retry()
			} else {
				a.Zero(out)
			}
			a.ErrorIs(err, errV3Expired)
			checkDisposedV3(t, x.s)
			_, err = x.c.retry()
			a.ErrorIs(err, errV3Expired)
			checkDisposedV3(t, x.c)
		})
	}
}

type advancingV3 struct {
	instant time.Time
	step    time.Duration
}

func (c *advancingV3) Now() time.Time {
	now := c.instant
	c.instant = c.instant.Add(c.step)
	return now
}

func TestV3ExpiryDuringWork(t *testing.T) {
	a := require.New(t)
	x := newSetupV3(t)
	x.toClientHello(t)
	_, err := x.s.feed(serverRouteV3, x.client[0])
	a.NoError(err)
	x.s.state.clock = &advancingV3{x.now.Now(), v3SetupBudget}
	out, err := x.s.feed(serverRouteV3, x.client[1])
	a.ErrorIs(err, errV3Expired)
	a.Zero(out)
	checkDisposedV3(t, x.s)
	y := newSetupV3(t)
	y.toConfirm(t)
	keys := y.s.state.pending.keys
	key := y.s.state.pending.ready
	y.s.state.clock = &advancingV3{y.now.Now(), v3SetupBudget}
	out, err = y.s.feed(serverRouteV3, y.f)
	a.ErrorIs(err, errV3Expired)
	a.Zero(out)
	a.Zero(*keys)
	a.Zero(*key)
	checkDisposedV3(t, y.s)
	y.now.move(-1)
	_, err = y.c.retry()
	a.ErrorIs(err, errV3Expired)
	checkDisposedV3(t, y.c)
}

func TestV3LimitsAndInvalidReservations(t *testing.T) {
	a := require.New(t)
	huge := v3Limits{math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64}
	for _, v := range []v3Limits{{0, 1, 2, 3}, {1, 0, 2, 3}, {1, 2, 0, 3}, {1, 2, 3, 0}, huge} {
		x := newSetupV3(t)
		x.toConfirm(t)
		// Construct authenticated limits explicitly in this test only.
		raw, err := x.s.state.pending.seal(x.f, x.s.state.channel, v)
		a.NoError(err)
		out, err := x.c.feed(clientRouteV3, raw)
		a.Zero(out)
		if v == huge {
			a.NoError(err)
			a.Equal(capsV3(), x.c.state.limits)
		} else {
			a.ErrorIs(err, errV3Limit)
			checkDisposedV3(t, x.c)
		}
	}
	now := timeV3()
	r := reserveV3(now, clientRouteV3)
	_, _, err := beginV3(r, v3Approval{route: serverRouteV3})
	a.ErrorIs(err, errV3Trust)
	for _, d := range []time.Duration{0, -1, v3SetupBudget + 1} {
		r.budget = d
		_, err = r.reserve()
		a.ErrorIs(err, errV3Clock)
	}
	r.budget = time.Second
	r.route.socket = 0
	_, err = r.reserve()
	a.ErrorIs(err, errV3Source)
	x := newSetupV3(t)
	_, err = awaitV3(reserveV3(now, serverRouteV3), x.c.state.id, v3ID{}, x.cookies, x.d.Broker())
	a.ErrorIs(err, errV3Flight)
}

func TestV3SetupWrongContextAndCredentials(t *testing.T) {
	t.Run("closed signer", func(t *testing.T) {
		a := require.New(t)
		x := newSetupV3(t)
		x.toClientHello(t)
		x.d.Close()
		// Closing preserves the public identity but disables signing.
		out, err := deliverV3(t, x.s, x.client)
		a.ErrorIs(err, errV3Proof)
		a.Zero(out)
		checkDisposedV3(t, x.s)
	})
	t.Run("missing identity", func(t *testing.T) {
		a := require.New(t)
		x := newSetupV3(t)
		x.toClientHello(t)
		x.s.state.signer = peercred.BrokerSigner{}
		out, err := deliverV3(t, x.s, x.client)
		a.ErrorIs(err, errV3Identity)
		a.Zero(out)
		checkDisposedV3(t, x.s)
	})
	t.Run("malformed KEM key after valid commitment", func(t *testing.T) {
		a := require.New(t)
		x := newSetupV3(t)
		s := x.c.state
		// Non-canonical ML-KEM public key encoding.
		copy(s.client[49:52], []byte{255, 255, 255})
		s.in.challenge.p = probeV3(s.id, commitmentV3(s.client))
		x.p = s.in.challenge.p[:]
		x.toClientHello(t)
		out, err := deliverV3(t, x.s, x.client)
		a.ErrorIs(err, errV3Exchange)
		a.Zero(out)
		checkDisposedV3(t, x.s)
	})
	for _, test := range []string{"relay role", "wrong probe", "wrong cookie", "stale hello", "wrong checkpoint"} {
		t.Run(test, func(t *testing.T) {
			a := require.New(t)
			x := newSetupV3(t)
			x.toServerHello(t)
			h := x.c.state.in.challenge
			s := logicalV3(x.server, 26)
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
			bad, err := h.fragments(v3Server, s)
			a.NoError(err)
			out, err := deliverV3(t, x.c, bad)
			a.ErrorIs(err, errV3Proof)
			a.Zero(out)
			checkDisposedV3(t, x.c)
		})
	}
}

func TestV3LateConfirmation(t *testing.T) {
	a := require.New(t)
	x := newSetupV3(t)
	x.toConfirm(t)
	x.now.move(v3SetupBudget)
	keys := x.s.state.pending.keys
	ready := x.s.state.pending.ready
	out, err := x.s.feed(serverRouteV3, x.f)
	a.ErrorIs(err, errV3Expired)
	a.Zero(out)
	a.Zero(*keys)
	a.Zero(*ready)
	checkDisposedV3(t, x.s)
}

func BenchmarkV3BrokerSetup(b *testing.B) {
	d := deploymentV3(b)
	now := timeV3()
	r := &v3Cookies{clock: now}
	defer r.close()
	approval := v3Approval{route: clientRouteV3, pin: d.Identity()}
	b.SetBytes(8614)
	b.ReportAllocs()
	for b.Loop() {
		c, probe, err := beginV3(reserveV3(now, clientRouteV3), approval)
		if err != nil {
			b.Fatal(err)
		}
		challenge, err := r.issue(clientAddrV3, probe[0])
		if err != nil {
			b.Fatal(err)
		}
		client, err := c.feed(clientRouteV3, challenge)
		if err != nil {
			b.Fatal(err)
		}
		channel, err := randomIDV3()
		if err != nil {
			b.Fatal(err)
		}
		s, err := awaitV3(reserveV3(now, serverRouteV3), c.state.id, channel, r, d.Broker())
		if err != nil {
			b.Fatal(err)
		}
		var server, f v3Result
		for _, raw := range client.wire {
			server, err = s.feed(serverRouteV3, raw)
			if err != nil {
				b.Fatal(err)
			}
		}
		for _, raw := range server.wire {
			f, err = c.feed(clientRouteV3, raw)
			if err != nil {
				b.Fatal(err)
			}
		}
		ready, err := s.feed(serverRouteV3, f.wire[0])
		if err != nil {
			b.Fatal(err)
		}
		_, err = c.feed(clientRouteV3, ready.wire[0])
		if err != nil {
			b.Fatal(err)
		}
		c.close()
		s.close()
	}
}

func BenchmarkV3Reassembly(b *testing.B) {
	_, r, h, c, s := wireV3(b)
	for _, tc := range []struct {
		name   string
		flight [][]byte
		kind   byte
		route  v3Route
		size   int64
	}{
		{"client", c, 3, serverRouteV3, 1265},
		{"broker", s, 4, clientRouteV3, 6592},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(tc.size)
			b.ReportAllocs()
			for b.Loop() {
				buf := v3Assembly{source: tc.route.remote, id: h.id(), kind: tc.kind}
				for i, raw := range tc.flight {
					p, err := parseV3(raw)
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
