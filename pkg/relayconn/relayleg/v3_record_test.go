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

// Only this test driver can claim the provisional traffic material.
// A production handoff must also enforce deployment trust, registration,
// store ownership, timing and publication as specified in RFC009.
func takeRecordsV3(p *v3Provisional, client bool, carrier v3Carrier) (v3Records, error) {
	if p == nil {
		return v3Records{}, errV3Consumed
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.keys == nil {
		return v3Records{}, errV3Consumed
	}
	l := &v3Leg{carrier: carrier, keys: p.keys, ceiling: math.MaxUint16, client: client}
	p.keys = nil
	return v3Records{leg: l}, nil
}

func appliedV3(t testing.TB, r v3Records) {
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
func fieldV3(b []byte, field protowire.Number, data []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(b, field, protowire.BytesType), data)
}

func numberV3(b []byte, field protowire.Number, n uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, field, protowire.VarintType), n)
}

func messageV3(data []byte) []byte {
	return fieldV3(nil, 3, fieldV3(nil, 1, data))
}

func fixturesV3() map[string][]byte {
	var token [32]byte
	var instance, match [16]byte
	for i := range token {
		token[i] = byte(32 + i)
	}
	for i := range instance {
		instance[i], match[i] = byte(16+i), byte(64+i)
	}
	const created, expiry = 1800000000, 1800000600
	base := fieldV3(nil, 1, token[:])
	create := numberV3(bytes.Clone(base), 2, 1)
	create = numberV3(create, 3, 1)
	create = numberV3(create, 4, created)
	create = numberV3(create, 5, created+86400)
	join := numberV3(bytes.Clone(base), 2, 2)
	join = numberV3(join, 3, 1)
	join = numberV3(join, 4, created)
	join = numberV3(join, 5, expiry)
	join = fieldV3(join, 6, instance[:])
	registered := numberV3(bytes.Clone(base), 2, 600)
	registered = numberV3(registered, 3, 3600)
	registered = numberV3(registered, 4, 1)
	registered = numberV3(registered, 5, expiry)
	registered = fieldV3(registered, 6, instance[:])
	matched := fieldV3(nil, 1, instance[:])
	matched = numberV3(matched, 2, expiry)
	matched = fieldV3(matched, 3, match[:])
	return map[string][]byte{
		"create":     fieldV3(nil, 1, create),
		"join":       fieldV3(nil, 1, join),
		"registered": fieldV3(nil, 2, registered),
		"matched":    fieldV3(nil, 8, matched),
		"refused":    fieldV3(nil, 7, numberV3(nil, 1, 1)),
		"ping":       fieldV3(nil, 4, nil),
		"pong":       fieldV3(nil, 5, nil),
	}
}

// captureV3 records complete ciphertexts, allowing tests to choose delivery
// order and byte mutations independently of stream framing.
type captureV3 struct {
	frames [][]byte
	closed bool
}

func (c *captureV3) write(_ context.Context, b []byte) error {
	c.frames = append(c.frames, bytes.Clone(b))
	return nil
}

func (c *captureV3) read(_ context.Context, _ v3Bounds) ([]byte, error) {
	if len(c.frames) == 0 {
		return nil, io.EOF
	}
	first := c.frames[0]
	c.frames = c.frames[1:]
	return first, nil
}

func (c *captureV3) abort() { c.closed = true }

func testLegsV3(t testing.TB, clientWire, serverWire v3Carrier) (v3Records, v3Records) {
	t.Helper()
	a := require.New(t)
	d := deploymentV3(t)
	access := publicV3()
	p, c, err := beginV3(access)
	a.NoError(err)
	w, s, err := answerV3(access, d.Relay(), c)
	a.NoError(err)
	candidate, err := p.finish(s)
	a.NoError(err)
	a.Equal(d.Identity(), candidate.client.id)
	client, err := takeRecordsV3(candidate.client, true, clientWire)
	a.NoError(err)
	t.Cleanup(client.close)
	server, err := takeRecordsV3(w.server, false, serverWire)
	a.NoError(err)
	t.Cleanup(server.close)
	_, err = takeRecordsV3(candidate.client, true, clientWire)
	a.ErrorIs(err, errV3Consumed)
	_, err = takeRecordsV3(w.server, false, serverWire)
	a.ErrorIs(err, errV3Consumed)
	candidate.discard()
	w.discard()
	a.Equal(client.leg.keys, server.leg.keys)
	return client, server
}

func transferV3(t testing.TB, tx, rx v3Records, raw []byte) {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	if _, ok := tx.leg.carrier.(*captureV3); ok {
		done <- tx.send(ctx, raw)
	} else {
		go func() { done <- tx.send(ctx, raw) }()
	}
	got, err := rx.receive(ctx)
	a.NoError(err)
	a.NoError(<-done)
	a.Equal(raw, got)
}

func registerV3(t testing.TB, client, server v3Records) {
	t.Helper()
	example := fixturesV3()
	transferV3(t, client, server, example["create"])
	transferV3(t, server, client, example["registered"])
	appliedV3(t, client)
	appliedV3(t, server)
}

func TestV3FirstRecordGate(t *testing.T) {
	a := require.New(t)
	ctx := t.Context()
	example := fixturesV3()
	wire := new(captureV3)
	client, server := testLegsV3(t, wire, wire)
	a.ErrorIs(client.send(ctx, make([]byte, 81)), errV3Framing)
	a.ErrorIs(client.send(ctx, nil), errV3Framing)
	a.Zero(client.leg.c2s)
	a.Empty(wire.frames)
	transferV3(t, client, server, example["join"])
	a.ErrorIs(server.send(ctx, make([]byte, 80)), errV3Framing)
	a.Zero(server.leg.s2c)
	transferV3(t, server, client, example["refused"])
	for _, r := range []v3Records{client, server} {
		a.False(r.leg.registered)
		a.ErrorIs(r.send(ctx, example["ping"]), errV3Order)
		a.Nil(r.leg.keys)
	}
	for _, first := range []bool{false, true} {
		c, s := testLegsV3(t, new(captureV3), new(captureV3))
		if first {
			a.ErrorIs(s.send(ctx, example["registered"]), errV3Order)
		} else {
			_, err := c.receive(ctx)
			a.ErrorIs(err, errV3Order)
		}
	}
}

func TestV3RegistrationEncodingBounds(t *testing.T) {
	a := require.New(t)
	// Upper bounds on field encodings only, before applying time policy.
	b := fieldV3(nil, 1, bytes.Repeat([]byte{1}, 32))
	id := bytes.Repeat([]byte{2}, 16)
	req := numberV3(bytes.Clone(b), 2, 2)
	req = numberV3(req, 3, 1)
	req = numberV3(req, 4, math.MaxUint64-1)
	req = numberV3(req, 5, math.MaxUint64)
	req = fieldV3(nil, 1, fieldV3(req, 6, id))
	reply := numberV3(bytes.Clone(b), 2, math.MaxUint32)
	reply = numberV3(reply, 3, math.MaxUint32)
	reply = numberV3(reply, 4, 1)
	reply = numberV3(reply, 5, math.MaxUint64)
	reply = fieldV3(nil, 2, fieldV3(reply, 6, id))
	a.Len(req, 80)
	a.Len(reply, 79)
	wire := new(captureV3)
	client, server := testLegsV3(t, wire, wire)
	transferV3(t, client, server, req)
	transferV3(t, server, client, reply)
	a.Equal(uint64(80), client.leg.c2s.used)
	a.Equal(uint64(79), client.leg.s2c.used)
}

func TestV3OneShotTransferRacesDiscard(t *testing.T) {
	a := require.New(t)
	d := deploymentV3(t)
	for range 16 {
		access := publicV3()
		p, c, err := beginV3(access)
		a.NoError(err)
		p.discard()
		wait, _, err := answerV3(access, d.Relay(), c)
		a.NoError(err)
		keys := wait.server.keys
		var wg sync.WaitGroup
		done := make(chan v3Records, 2)
		for range 2 {
			alias := wait
			wg.Go(func() {
				r, _ := takeRecordsV3(alias.server, false, new(captureV3))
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

func BenchmarkV3Records(b *testing.B) {
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"ping", fixturesV3()["ping"]},
		{"chat", messageV3(make([]byte, 528))},
		{"large", messageV3(make([]byte, 65447))},
	} {
		b.Run(tc.name, func(b *testing.B) {
			wire := new(captureV3)
			c, s := testLegsV3(b, wire, wire)
			registerV3(b, c, s)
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

func TestV3RecordBoundaries(t *testing.T) {
	a := require.New(t)
	ctx := t.Context()
	wire := new(captureV3)
	c, s := testLegsV3(t, wire, wire)
	registerV3(t, c, s)
	example := fixturesV3()
	transferV3(t, s, c, example["matched"])
	transferV3(t, c, s, example["ping"])
	transferV3(t, s, c, example["pong"])
	a.Equal(v3Usage{2, uint64(len(example["create"]) + len(example["ping"]))}, c.leg.c2s)
	a.Equal(c.leg.c2s, s.leg.c2s)
	a.Equal(c.leg.s2c, s.leg.s2c)

	before := c.leg.c2s
	a.ErrorIs(c.send(ctx, messageV3(make([]byte, 65512))), errV3Framing)
	a.Equal(before, c.leg.c2s)
	transferV3(t, c, s, messageV3(make([]byte, 65511)))
	a.Equal(before.used+65519, c.leg.c2s.used)
	c.leg.ceiling = 1024
	before = c.leg.c2s
	a.ErrorIs(c.send(ctx, make([]byte, 1009)), errV3Framing)
	a.Equal(before, c.leg.c2s)
	transferV3(t, c, s, make([]byte, 1008))
}

func TestV3RecordRejection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*v3Leg, [][]byte) [][]byte
		want   error
	}{
		{"tag", func(_ *v3Leg, q [][]byte) [][]byte { q[0][len(q[0])-1] ^= 1; return q }, errV3Tag},
		{"ciphertext", func(_ *v3Leg, q [][]byte) [][]byte { q[0][0] ^= 1; return q }, errV3Tag},
		{"gap", func(_ *v3Leg, q [][]byte) [][]byte { return q[1:] }, errV3Tag},
		{"truncated", func(_ *v3Leg, q [][]byte) [][]byte { q[0] = q[0][:17]; return q }, errV3Tag},
		{"empty", func(_ *v3Leg, q [][]byte) [][]byte { q[0] = nil; return q }, errV3Framing},
		{"too large", func(_ *v3Leg, q [][]byte) [][]byte { q[0] = make([]byte, 65536); return q }, errV3Framing},
		{"wrong role", func(l *v3Leg, q [][]byte) [][]byte { l.client = true; return q }, errV3Tag},
		{"prior transcript", func(l *v3Leg, q [][]byte) [][]byte { l.keys.final[0] ^= 1; return q }, errV3Tag},
		{"other key", func(l *v3Leg, q [][]byte) [][]byte { l.keys.c2s.key[0] ^= 1; return q }, errV3Tag},
		{"other nonce", func(l *v3Leg, q [][]byte) [][]byte { l.keys.c2s.base[0] ^= 1; return q }, errV3Tag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			ctx := t.Context()
			wire := new(captureV3)
			c, s := testLegsV3(t, wire, wire)
			registerV3(t, c, s)
			keys := s.leg.keys
			before := s.leg.c2s
			for range 2 {
				a.NoError(c.send(ctx, fixturesV3()["ping"]))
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
			a.ErrorIs(err, errV3Closed)
			a.ErrorIs(s.send(ctx, fixturesV3()["pong"]), errV3Closed)
		})
	}
}

func TestV3ReplayAndNewLeg(t *testing.T) {
	a := require.New(t)
	wire := new(captureV3)
	c, s := testLegsV3(t, wire, wire)
	registerV3(t, c, s)
	example := fixturesV3()["ping"]
	a.NoError(c.send(t.Context(), example))
	old := bytes.Clone(wire.frames[0])
	b, err := s.receive(t.Context())
	a.NoError(err)
	a.Equal(example, b)
	wire.frames = [][]byte{bytes.Clone(old)}
	b, err = s.receive(t.Context())
	a.ErrorIs(err, errV3Tag)
	a.Nil(b)
	fresh := new(captureV3)
	x, y := testLegsV3(t, fresh, fresh)
	registerV3(t, x, y)
	fresh.frames = [][]byte{old}
	b, err = y.receive(t.Context())
	a.ErrorIs(err, errV3Tag)
	a.Nil(b)
}

func TestV3RecordBudget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before v3Usage
	}{
		{"last record", v3Usage{v3RecordLimit - 1, 600}},
		{"last bytes", v3Usage{1, v3ByteLimit - 2}},
		{"beyond record budget", v3Usage{math.MaxUint64, 600}},
		{"insufficient bytes", v3Usage{1, v3ByteLimit - 1}},
		{"beyond byte budget", v3Usage{1, math.MaxUint64}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			wire := new(captureV3)
			c, s := testLegsV3(t, wire, wire)
			registerV3(t, c, s)
			before := tc.before
			c.leg.c2s, s.leg.c2s = before, before
			ping := fixturesV3()["ping"]
			if before.seq < v3RecordLimit && before.used <= v3ByteLimit-2 {
				transferV3(t, c, s, ping)
				before.seq++
				before.used += 2
			} else if before.used == v3ByteLimit-1 {
				// A complete two-byte message cannot fit on receive.
				wire.frames = [][]byte{make([]byte, len(ping)+v3Tag)}
			}
			a.ErrorIs(c.send(t.Context(), ping), errV3Limit)
			a.Nil(c.leg.keys)
			b, err := s.receive(t.Context())
			a.ErrorIs(err, errV3Limit)
			a.Nil(b)
			a.Nil(s.leg.keys)
			a.Equal(before, c.leg.c2s)
			a.Equal(before, s.leg.c2s)
		})
	}
}

func TestV3ConcurrentSends(t *testing.T) {
	a := require.New(t)
	wire := new(captureV3)
	c, s := testLegsV3(t, wire, wire)
	registerV3(t, c, s)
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

type writeFaultV3 struct {
	net.Conn
	faultAt, calls int
	short          bool
	err            error
}

func (w *writeFaultV3) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.faultAt {
		if w.short {
			return len(p) - 1, w.err
		}
		return len(p), w.err
	}
	return len(p), nil
}

func TestV3FailedWritesSpendSequence(t *testing.T) {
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
		conn := &writeFaultV3{Conn: left, faultAt: tc.at, short: tc.short, err: tc.err}
		c, _ := testLegsV3(t, v3Stream{conn}, v3Stream{right})
		alias := c
		data := fixturesV3()["join"]
		err := c.send(t.Context(), data)
		a.ErrorIs(err, cmp.Or(tc.err, io.ErrShortWrite))
		a.Equal(v3Usage{1, uint64(len(data))}, c.leg.c2s)
		a.Nil(c.leg.keys)
		a.ErrorIs(alias.send(t.Context(), data), errV3Closed)
		a.Equal(tc.at, conn.calls)
	}
}

type signalConnV3 struct {
	net.Conn
	ready chan struct{}
	once  sync.Once
}

func (c *signalConnV3) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.ready) })
	return c.Conn.Read(p)
}
func (c *signalConnV3) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.ready) })
	return c.Conn.Write(p)
}

func TestV3CloseAndCancelBlockedIO(t *testing.T) {
	for _, write := range []bool{false, true} {
		for _, cancelIO := range []bool{false, true} {
			a := require.New(t)
			left, right := net.Pipe()
			signal := &signalConnV3{Conn: left, ready: make(chan struct{})}
			c, s := testLegsV3(t, v3Stream{signal}, v3Stream{right})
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
					done <- target.send(ctx, fixturesV3()["create"])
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
