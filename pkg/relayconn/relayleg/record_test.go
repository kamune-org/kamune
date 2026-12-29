package relayleg

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

func applied(t testing.TB, r recordState) {
	t.Helper()
	a := require.New(t)
	l := r.leg
	l.mu.Lock()
	defer l.mu.Unlock()
	a.NotNil(l.keys)
	a.False(l.registered)
	a.Equal(uint64(1), l.c2s.seq)
	a.Equal(uint64(1), l.s2c.seq)
	l.registered = true
}

// Canonical protobuf samples only. No v2 schema, no new dispatch.
// This fixture includes values from relay.cutoff in components.json.
func vectorField(b []byte, field protowire.Number, data []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(b, field, protowire.BytesType), data)
}

func number(b []byte, field protowire.Number, n uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, field, protowire.VarintType), n)
}

func message(data []byte) []byte {
	return vectorField(nil, 3, vectorField(nil, 1, data))
}

func fixtures() map[string][]byte {
	var token [32]byte
	var instance, match [16]byte
	for i := range token {
		token[i] = byte(32 + i)
	}
	for i := range instance {
		instance[i], match[i] = byte(16+i), byte(64+i)
	}
	const created, expiry = 1800000000, 1800000600
	base := vectorField(nil, 1, token[:])
	create := number(bytes.Clone(base), 2, 1)
	create = number(create, 3, 1)
	create = number(create, 4, created)
	create = number(create, 5, created+86400)
	join := number(bytes.Clone(base), 2, 2)
	join = number(join, 3, 1)
	join = number(join, 4, created)
	join = number(join, 5, expiry)
	join = vectorField(join, 6, instance[:])
	registered := number(bytes.Clone(base), 2, 600)
	registered = number(registered, 3, 3600)
	registered = number(registered, 4, 1)
	registered = number(registered, 5, expiry)
	registered = vectorField(registered, 6, instance[:])
	matched := vectorField(nil, 1, instance[:])
	matched = number(matched, 2, expiry)
	matched = vectorField(matched, 3, match[:])
	return map[string][]byte{
		"create":     vectorField(nil, 1, create),
		"join":       vectorField(nil, 1, join),
		"registered": vectorField(nil, 2, registered),
		"matched":    vectorField(nil, 8, matched),
		"refused":    vectorField(nil, 7, number(nil, 1, 1)),
		"ping":       vectorField(nil, 4, nil),
		"pong":       vectorField(nil, 5, nil),
	}
}

// recordCapture records complete ciphertexts, allowing tests to choose delivery
// order and byte mutations independently of stream framing.
type recordCapture struct {
	frames [][]byte
	closed bool
}

func (c *recordCapture) write(_ context.Context, b []byte) error {
	c.frames = append(c.frames, bytes.Clone(b))
	return nil
}

func (c *recordCapture) read(_ context.Context, _ frameBounds) ([]byte, error) {
	if len(c.frames) == 0 {
		return nil, io.EOF
	}
	first := c.frames[0]
	c.frames = c.frames[1:]
	return first, nil
}

func (c *recordCapture) abort() { c.closed = true }

func testLegs(t testing.TB, clientWire, serverWire frameCarrier) (recordState, recordState) {
	t.Helper()
	a := require.New(t)
	d := deployment(t)
	access := publicAccess()
	p, c, err := begin(access)
	a.NoError(err)
	w, s, err := answer(access, d.Relay(), c)
	a.NoError(err)
	candidate, err := p.finish(s)
	a.NoError(err)
	a.Equal(d.Identity(), candidate.client.id)
	client, err := takeRecords(candidate.client, true, clientWire)
	a.NoError(err)
	t.Cleanup(client.close)
	server, err := takeRecords(w.server, false, serverWire)
	a.NoError(err)
	t.Cleanup(server.close)
	_, err = takeRecords(candidate.client, true, clientWire)
	a.ErrorIs(err, errConsumed)
	_, err = takeRecords(w.server, false, serverWire)
	a.ErrorIs(err, errConsumed)
	candidate.discard()
	w.discard()
	a.Equal(client.leg.keys, server.leg.keys)
	return client, server
}

func transfer(t testing.TB, tx, rx recordState, raw []byte) {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	if _, ok := tx.leg.carrier.(*recordCapture); ok {
		done <- tx.send(ctx, raw)
	} else {
		go func() { done <- tx.send(ctx, raw) }()
	}
	got, err := rx.receive(ctx)
	a.NoError(err)
	a.NoError(<-done)
	a.Equal(raw, got)
}

func register(t testing.TB, client, server recordState) {
	t.Helper()
	example := fixtures()
	transfer(t, client, server, example["create"])
	transfer(t, server, client, example["registered"])
	applied(t, client)
	applied(t, server)
}

func TestFirstRecordGate(t *testing.T) {
	a := require.New(t)
	ctx := t.Context()
	example := fixtures()
	wire := new(recordCapture)
	client, server := testLegs(t, wire, wire)
	a.ErrorIs(client.send(ctx, make([]byte, 81)), errFraming)
	a.ErrorIs(client.send(ctx, nil), errFraming)
	a.Zero(client.leg.c2s)
	a.Empty(wire.frames)
	transfer(t, client, server, example["join"])
	a.ErrorIs(server.send(ctx, make([]byte, 80)), errFraming)
	a.Zero(server.leg.s2c)
	transfer(t, server, client, example["refused"])
	for _, r := range []recordState{client, server} {
		a.False(r.leg.registered)
		a.ErrorIs(r.send(ctx, example["ping"]), errOrder)
		a.Nil(r.leg.keys)
	}
	for _, first := range []bool{false, true} {
		c, s := testLegs(t, new(recordCapture), new(recordCapture))
		if first {
			a.ErrorIs(s.send(ctx, example["registered"]), errOrder)
		} else {
			_, err := c.receive(ctx)
			a.ErrorIs(err, errOrder)
		}
	}
}

func TestRegistrationEncodingBounds(t *testing.T) {
	a := require.New(t)
	// Upper bounds on field encodings only, before applying time policy.
	b := vectorField(nil, 1, bytes.Repeat([]byte{1}, 32))
	id := bytes.Repeat([]byte{2}, 16)
	req := number(bytes.Clone(b), 2, 2)
	req = number(req, 3, 1)
	req = number(req, 4, math.MaxUint64-1)
	req = number(req, 5, math.MaxUint64)
	req = vectorField(nil, 1, vectorField(req, 6, id))
	reply := number(bytes.Clone(b), 2, math.MaxUint32)
	reply = number(reply, 3, math.MaxUint32)
	reply = number(reply, 4, 1)
	reply = number(reply, 5, math.MaxUint64)
	reply = vectorField(nil, 2, vectorField(reply, 6, id))
	a.Len(req, 80)
	a.Len(reply, 79)
	wire := new(recordCapture)
	client, server := testLegs(t, wire, wire)
	transfer(t, client, server, req)
	transfer(t, server, client, reply)
	a.Equal(uint64(80), client.leg.c2s.used)
	a.Equal(uint64(79), client.leg.s2c.used)
}

func TestOneShotTransferRacesDiscard(t *testing.T) {
	a := require.New(t)
	d := deployment(t)
	for range 16 {
		access := publicAccess()
		p, c, err := begin(access)
		a.NoError(err)
		p.discard()
		wait, _, err := answer(access, d.Relay(), c)
		a.NoError(err)
		keys := wait.server.keys
		var wg sync.WaitGroup
		done := make(chan recordState, 2)
		for range 2 {
			alias := wait
			wg.Go(func() {
				r, _ := takeRecords(alias.server, false, new(recordCapture))
				done <- r
			})
		}
		wg.Go(wait.discard)
		wg.Wait()
		close(done)
		winners := 0
		for r := range done {
			if r.leg != nil {
				winners++
				a.Same(keys, r.leg.keys)
				a.NotZero(*keys)
				r.close()
			}
		}
		a.LessOrEqual(winners, 1)
		a.Zero(*keys)
		a.Nil(wait.server.keys)
	}
}

func BenchmarkRecords(b *testing.B) {
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"ping", fixtures()["ping"]},
		{"chat", message(make([]byte, 528))},
		{"large", message(make([]byte, 65447))},
	} {
		b.Run(tc.name, func(b *testing.B) {
			wire := new(recordCapture)
			c, s := testLegs(b, wire, wire)
			register(b, c, s)
			b.SetBytes(int64(len(tc.body)))
			b.ReportAllocs()
			for b.Loop() {
				if err := c.send(b.Context(), tc.body); err != nil {
					b.Fatal(err)
				}
				if _, err := s.receive(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestRecordBoundaries(t *testing.T) {
	a := require.New(t)
	ctx := t.Context()
	wire := new(recordCapture)
	c, s := testLegs(t, wire, wire)
	register(t, c, s)
	example := fixtures()
	transfer(t, s, c, example["matched"])
	transfer(t, c, s, example["ping"])
	transfer(t, s, c, example["pong"])
	a.Equal(keyUsage{2, uint64(len(example["create"]) + len(example["ping"]))}, c.leg.c2s)
	a.Equal(c.leg.c2s, s.leg.c2s)
	a.Equal(c.leg.s2c, s.leg.s2c)

	before := c.leg.c2s
	a.ErrorIs(c.send(ctx, message(make([]byte, 65512))), errFraming)
	a.Equal(before, c.leg.c2s)
	transfer(t, c, s, message(make([]byte, 65511)))
	a.Equal(before.used+65519, c.leg.c2s.used)
	c.leg.ceiling = 1024
	before = c.leg.c2s
	a.ErrorIs(c.send(ctx, make([]byte, 1009)), errFraming)
	a.Equal(before, c.leg.c2s)
	transfer(t, c, s, make([]byte, 1008))
}

func TestRecordRejection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*relayLeg, [][]byte) [][]byte
		want   error
	}{
		{"tag", func(_ *relayLeg, q [][]byte) [][]byte { q[0][len(q[0])-1] ^= 1; return q }, errTag},
		{"ciphertext", func(_ *relayLeg, q [][]byte) [][]byte { q[0][0] ^= 1; return q }, errTag},
		{"gap", func(_ *relayLeg, q [][]byte) [][]byte { return q[1:] }, errTag},
		{"truncated", func(_ *relayLeg, q [][]byte) [][]byte { q[0] = q[0][:17]; return q }, errTag},
		{"empty", func(_ *relayLeg, q [][]byte) [][]byte { q[0] = nil; return q }, errFraming},
		{"too large", func(_ *relayLeg, q [][]byte) [][]byte { q[0] = make([]byte, 65536); return q }, errFraming},
		{"wrong role", func(l *relayLeg, q [][]byte) [][]byte { l.client = true; return q }, errTag},
		{"prior transcript", func(l *relayLeg, q [][]byte) [][]byte { l.keys.final[0] ^= 1; return q }, errTag},
		{"other key", func(l *relayLeg, q [][]byte) [][]byte { l.keys.c2s.key[0] ^= 1; return q }, errTag},
		{"other nonce", func(l *relayLeg, q [][]byte) [][]byte { l.keys.c2s.base[0] ^= 1; return q }, errTag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			ctx := t.Context()
			wire := new(recordCapture)
			c, s := testLegs(t, wire, wire)
			register(t, c, s)
			keys := s.leg.keys
			before := s.leg.c2s
			for range 2 {
				a.NoError(c.send(ctx, fixtures()["ping"]))
			}
			wire.frames = tc.change(s.leg, wire.frames)
			plain, err := s.receive(ctx)
			a.ErrorIs(err, tc.want)
			a.Nil(plain)
			a.Equal(before, s.leg.c2s)
			a.True(wire.closed)
			a.Zero(*keys)
			a.Nil(s.leg.keys)
			_, err = s.receive(ctx)
			a.ErrorIs(err, errClosed)
			a.ErrorIs(s.send(ctx, fixtures()["pong"]), errClosed)
		})
	}
}

func TestReplayAndNewLeg(t *testing.T) {
	a := require.New(t)
	wire := new(recordCapture)
	c, s := testLegs(t, wire, wire)
	register(t, c, s)
	example := fixtures()["ping"]
	a.NoError(c.send(t.Context(), example))
	old := bytes.Clone(wire.frames[0])
	b, err := s.receive(t.Context())
	a.NoError(err)
	a.Equal(example, b)
	wire.frames = [][]byte{bytes.Clone(old)}
	b, err = s.receive(t.Context())
	a.ErrorIs(err, errTag)
	a.Nil(b)
	fresh := new(recordCapture)
	x, y := testLegs(t, fresh, fresh)
	register(t, x, y)
	fresh.frames = [][]byte{old}
	b, err = y.receive(t.Context())
	a.ErrorIs(err, errTag)
	a.Nil(b)
}

func TestRecordBudget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before keyUsage
	}{
		{"last record", keyUsage{recordLimit - 1, 600}},
		{"last bytes", keyUsage{1, byteLimit - 2}},
		{"beyond record budget", keyUsage{math.MaxUint64, 600}},
		{"insufficient bytes", keyUsage{1, byteLimit - 1}},
		{"beyond byte budget", keyUsage{1, math.MaxUint64}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			wire := new(recordCapture)
			c, s := testLegs(t, wire, wire)
			register(t, c, s)
			before := tc.before
			c.leg.c2s, s.leg.c2s = before, before
			ping := fixtures()["ping"]
			if before.seq < recordLimit && before.used <= byteLimit-2 {
				transfer(t, c, s, ping)
				before.seq++
				before.used += 2
			} else if before.used == byteLimit-1 {
				// A complete two-byte message cannot fit on receive.
				wire.frames = [][]byte{make([]byte, len(ping)+tagSize)}
			}
			a.ErrorIs(c.send(t.Context(), ping), errLimit)
			a.Nil(c.leg.keys)
			b, err := s.receive(t.Context())
			a.ErrorIs(err, errLimit)
			a.Nil(b)
			a.Nil(s.leg.keys)
			a.Equal(before, c.leg.c2s)
			a.Equal(before, s.leg.c2s)
		})
	}
}

func TestConcurrentSends(t *testing.T) {
	a := require.New(t)
	wire := new(recordCapture)
	c, s := testLegs(t, wire, wire)
	register(t, c, s)
	const count = 64
	results := make(chan error, count)
	var writes sync.WaitGroup
	for i := range count {
		alias := c
		writes.Go(func() {
			results <- alias.send(t.Context(), binary.BigEndian.AppendUint64(nil, uint64(i)))
		})
	}
	writes.Wait()
	close(results)
	for err := range results {
		a.NoError(err)
	}
	seen := map[uint64]bool{}
	for range count {
		b, err := s.receive(t.Context())
		a.NoError(err)
		i := binary.BigEndian.Uint64(b)
		a.Less(i, uint64(count))
		a.False(seen[i])
		seen[i] = true
	}
	a.Equal(c.leg.c2s, s.leg.c2s)
	a.Equal(uint64(count+1), s.leg.c2s.seq)
}

type writeFault struct {
	net.Conn
	faultAt, calls int
	short          bool
	err            error
}

func (w *writeFault) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.faultAt {
		if w.short {
			return len(p) - 1, w.err
		}
		return len(p), w.err
	}
	return len(p), nil
}

func TestFailedWritesSpendSequence(t *testing.T) {
	for _, tc := range []struct {
		at    int
		short bool
		err   error
	}{
		{1, true, nil}, {1, false, io.ErrClosedPipe}, {2, true, io.ErrClosedPipe},
		{2, true, nil}, {2, false, io.ErrClosedPipe},
	} {
		a := require.New(t)
		left, right := net.Pipe()
		conn := &writeFault{Conn: left, faultAt: tc.at, short: tc.short, err: tc.err}
		c, _ := testLegs(t, streamCarrier{conn}, streamCarrier{right})
		alias := c
		data := fixtures()["join"]
		err := c.send(t.Context(), data)
		a.ErrorIs(err, cmp.Or(tc.err, io.ErrShortWrite))
		a.Equal(keyUsage{1, uint64(len(data))}, c.leg.c2s)
		a.Nil(c.leg.keys)
		a.ErrorIs(alias.send(t.Context(), data), errClosed)
		a.Equal(tc.at, conn.calls)
	}
}

type signalConn struct {
	net.Conn
	ready chan struct{}
	once  sync.Once
}

func (c *signalConn) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.ready) })
	return c.Conn.Read(p)
}
func (c *signalConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.ready) })
	return c.Conn.Write(p)
}

func TestCloseAndCancelBlockedIO(t *testing.T) {
	for _, write := range []bool{false, true} {
		for _, cancelIO := range []bool{false, true} {
			a := require.New(t)
			left, right := net.Pipe()
			signal := &signalConn{Conn: left, ready: make(chan struct{})}
			c, s := testLegs(t, streamCarrier{signal}, streamCarrier{right})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			target := c
			if !write {
				target = s
				s.leg.carrier, c.leg.carrier = c.leg.carrier, s.leg.carrier
			}
			keys := target.leg.keys
			go func() {
				if write {
					done <- target.send(ctx, fixtures()["create"])
				} else {
					b, err := target.receive(ctx)
					if b != nil {
						t.Error("receive returned partial plaintext")
					}
					done <- err
				}
			}()
			select {
			case <-signal.ready:
			case <-time.After(time.Second):
				t.Fatal("I/O never started")
			}
			if cancelIO {
				cancel()
			} else {
				go target.close()
			}
			select {
			case err := <-done:
				a.Error(err)
			case <-time.After(time.Second):
				t.Fatal("close blocked behind I/O")
			}
			a.Zero(*keys)
			a.Nil(target.leg.keys)
		}
	}
}
