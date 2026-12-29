package peer

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
)

// Reserve a single exact intent for these tests. There is no production
// path through this owner and no policy for authorizing session history.
type reservation struct {
	sync.Mutex
	want              attachment
	invalidate        func() func()
	done              <-chan struct{}
	end               time.Time
	commits, releases int
	reason            ending
	fail              error
	afterCommit       func()
	route             []byte
}

func reserve(t testing.TB, v *verified) *reservation {
	t.Helper()
	id, err := v.h.tentativeID()
	a := require.New(t)
	a.NoError(err)
	return &reservation{want: attachment{
		id: id, pin: v.pin, req: v.h.req, result: v.h.result,
		final: v.h.digest(), side: v.h.side,
	}}
}

func (o *reservation) abandon() error { return nil }

func (o *reservation) attach(ctx context.Context, got attachment, life recordLifetime, borrow rootBorrow) error {
	o.Lock()
	defer o.Unlock()
	if got != o.want || o.commits != 0 {
		return ErrState
	}
	if o.fail != nil {
		return o.fail
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	paired := got.req.generation != (generation{}) && got.req.generation == got.result.generation
	if paired != (borrow != nil) {
		return ErrReconnectRoot
	}
	if borrow != nil {
		if err := borrow(func(root []byte) error {
			o.route = bytes.Clone(root)
			return nil
		}); err != nil {
			return err
		}
	}
	o.commits++
	o.invalidate, o.done = life.invalidate, life.done
	if o.afterCommit != nil {
		o.afterCommit()
	}
	return nil
}

func (o *reservation) detach(got attachment, why ending, end time.Time) {
	o.Lock()
	defer o.Unlock()
	if got != o.want || o.commits != 1 || o.releases != 0 {
		panic("detached wrong attachment")
	}
	o.releases++
	o.end = end
	o.reason = why
	o.invalidate = nil
}

func (o *reservation) revoke() {
	o.Lock()
	release := o.invalidate()
	o.Unlock()
	release()
}

func confirmed(t testing.TB, ctx context.Context, left, right policy, req request, result decision) (*verified, *verified) {
	t.Helper()
	a := require.New(t)
	c, s, second, proof := flights(t, ctx, left, right)
	dial, err := c.acceptResponder(second, proof)
	a.NoError(err)
	t.Cleanup(dial.h.discard)
	auth, err := dial.initiate(req)
	a.NoError(err)
	listen, err := s.acceptInitiator(auth)
	a.NoError(err)
	t.Cleanup(listen.h.discard)
	var out bytes.Buffer
	var reserved sessionID
	a.NoError(listen.reply(result, func(id sessionID) error {
		reserved = id
		return nil
	}, out.Write))
	_, err = dial.h.open(confirm, out.Bytes())
	a.NoError(err)
	if result.outcome != busy && result.outcome != stop {
		id, err := dial.h.tentativeID()
		a.NoError(err)
		a.Equal(reserved, id)
	}
	return dial, listen
}

func confirmedNew(t testing.TB, ctx context.Context) (*verified, *verified) {
	t.Helper()
	l, r := freshKey(t), freshKey(t)
	return confirmed(t, ctx, testPolicy(l, r.Identity()), testPolicy(r, l.Identity()),
		request{mode: wantNew}, decision{outcome: newSession})
}

func pipe(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	a := require.New(t)
	l, r := net.Pipe()
	for _, c := range []net.Conn{l, r} {
		a.NoError(c.SetDeadline(time.Now().Add(10 * time.Second)))
		t.Cleanup(func() { _ = c.Close() })
	}
	return l, r
}

func install(t testing.TB, v *verified, w carrier) (records, *reservation) {
	t.Helper()
	a := require.New(t)
	o := reserve(t, v)
	r, err := v.activate(w, o)
	a.NoError(err)
	t.Cleanup(r.interrupt)
	a.Equal(1, o.commits)
	a.Zero(*v.h)
	return r, o
}

func connected(t testing.TB) (records, records) {
	t.Helper()
	dial, listen := confirmedNew(t, t.Context())
	l, r := pipe(t)
	client, _ := install(t, dial, stream{l})
	server, _ := install(t, listen, stream{r})
	return client, server
}

func asyncSend(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	return done
}

func TestConnectionInstallation(t *testing.T) {
	a := require.New(t)
	dial, listen := confirmedNew(t, t.Context())
	l, r := pipe(t)
	other := *dial
	client, co := install(t, dial, stream{l})
	server, so := install(t, listen, stream{r})
	again, err := other.activate(stream{l}, co)
	a.ErrorIs(err, ErrState)
	a.Zero(again)
	a.Equal(client.attached.id, server.attached.id)
	a.Equal(client.attached.final, server.attached.final)
	a.Len(client.exporter, 64)
	a.NotZero([64]byte(client.exporter))
	a.Equal(client.exporter, server.exporter)
	a.Equal(c2s, client.out.code)
	a.Equal(s2c, client.in.code)
	a.Equal(c2s, server.in.code)
	a.Equal(s2c, server.out.code)
	key := client.local
	exp := client.exporter
	in, out := client.in, client.out
	copyOfClient := client
	a.ErrorIs(client.send(chat, make([]byte, maxPlaintext)), ErrTooLarge)
	a.Zero(out.count)
	send := asyncSend(func() error { return copyOfClient.send(chat, []byte("hello")) })
	rec, err := server.read(true)
	a.NoError(err)
	a.NoError(<-send)
	a.EqualValues(1, rec.metadata.Sequence)
	a.Equal([]byte("hello"), rec.data)
	a.Equal(key.Identity(), rec.signed.Signer)
	a.EqualValues(1, out.count)
	send = asyncSend(func() error { return client.send(closeChat, nil) })
	rec, err = server.read(true)
	a.ErrorIs(err, ErrPeerClose)
	a.Zero(rec)
	a.NoError(<-send)
	a.Equal(localClose, co.reason)
	a.Equal(peerClose, so.reason)
	a.EqualValues(2, out.count)
	a.Nil(in.aead)
	a.Nil(out.aead)
	a.Zero([64]byte(exp))
	a.ErrorIs(copyOfClient.send(chat, nil), ErrRetired)
	_, err = server.read(false)
	a.ErrorIs(err, ErrRetired)
	client.interrupt()
	server.interrupt()
	a.Equal(1, co.releases)
	a.Equal(1, so.releases)
	a.True(key.SameActive(key))
}

func TestRecordActivationFailures(t *testing.T) {
	for _, side := range []role{dialer, listener} {
		for _, name := range []string{"no-owner", "stale", "absent", "intent", "storage", "cancel-before", "cancel-after"} {
			t.Run(name, func(t *testing.T) {
				a := require.New(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				c, s := confirmedNew(t, ctx)
				v := c
				if side == listener {
					v = s
				}
				o := reserve(t, v)
				pins := v.pins.(*memoryPins)
				var owner recordOwner = o
				want := ErrState
				switch name {
				case "no-owner":
					owner = nil
				case "stale":
					pins.change(func(r *peerpin.Revision) { r.Contact[1]++ })
					want = ErrPinChanged
				case "absent":
					v.pin = peerpin.Revision{Scope: v.pin.Scope, Contact: v.pin.Contact}
					pins.change(func(r *peerpin.Revision) { *r = v.pin })
					o.want.pin = v.pin
				case "intent":
					o.want.final[0] ^= 1
				case "storage":
					o.fail = io.ErrShortWrite
					want = o.fail
				case "cancel-before":
					cancel()
					want = context.Canceled
				case "cancel-after":
					o.afterCommit = cancel
					want = context.Canceled
				}
				l, r := pipe(t)
				conn, err := v.activate(stream{l}, owner)
				a.ErrorIs(err, want)
				a.Zero(conn)
				a.Zero(*v.h)
				if name == "cancel-after" {
					a.Equal(1, o.commits)
					a.Equal(1, o.releases)
					a.Equal(interrupted, o.reason)
				} else {
					a.Zero(o.commits)
					a.Zero(o.releases)
				}
				_, err = r.Read(make([]byte, 1))
				a.ErrorIs(err, io.EOF)
				_, err = v.activate(stream{l}, o)
				a.ErrorIs(err, ErrState)
			})
		}
	}
}

func TestRecordWireOrder(t *testing.T) {
	a := require.New(t)
	c, s := connected(t)
	const count = 32
	for _, ends := range [][2]records{{c, s}, {s, c}} {
		sender, receiver := ends[0], ends[1]
		var writes []<-chan error
		for i := range count {
			writes = append(writes, asyncSend(func() error { return sender.send(chat, []byte{byte(i)}) }))
		}
		seen := make(map[byte]bool)
		for i := range count {
			rec, err := receiver.read(false)
			a.NoError(err)
			a.EqualValues(i+1, rec.metadata.Sequence)
			a.Len(rec.data, 1)
			a.False(seen[rec.data[0]])
			seen[rec.data[0]] = true
		}
		for _, sent := range writes {
			a.NoError(<-sent)
		}
		a.Equal(sender.out.count, receiver.in.count)
		a.Equal(sender.out.used, receiver.in.used)
	}
}

func TestOnlyOneInstallationMayClaimAnExchange(t *testing.T) {
	a := require.New(t)
	c, _ := confirmedNew(t, t.Context())
	alias := *c
	left, _ := pipe(t)
	o := reserve(t, c)
	start := make(chan struct{})
	type result struct {
		r   records
		err error
	}
	results := make(chan result, 2)
	for _, v := range []*verified{c, &alias} {
		go func() {
			<-start
			r, err := v.activate(stream{left}, o)
			results <- result{r, err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	a.NoError(first.err)
	defer first.r.interrupt()
	a.ErrorIs(second.err, ErrState)
	a.Zero(second.r)
	a.Equal(1, o.commits)
}

func TestContinuationReversesRolesWithFreshTraffic(t *testing.T) {
	a := require.New(t)
	alice, bob := freshKey(t), freshKey(t)
	first, second := testPolicy(alice, bob.Identity()), testPolicy(bob, alice.Identity())
	g := generation{1}
	req := request{mode: continueOnly, generation: g, id: exampleID}
	result := decision{outcome: continued, generation: g}
	var prior []byte
	var exporter [64]byte
	for i := range 2 {
		dial, listen := confirmed(t, t.Context(), first, second, req, result)
		l, r := pipe(t)
		c, _ := install(t, dial, stream{l})
		s, _ := install(t, listen, stream{r})
		a.Equal(req.id, c.attached.id)
		a.Equal(req.id, s.attached.id)
		a.NotEqual(exporter, [64]byte(c.exporter))
		exporter = [64]byte(c.exporter)
		a.Zero(c.out.count)
		a.Zero(s.out.count)
		if i == 0 {
			plain, err := c.out.prepare(c.local, chat, nil, time.Now())
			a.NoError(err)
			prior, err = c.out.seal(plain)
			a.NoError(err)
			sent := asyncSend(func() error { _, err := c.wire.writeFrame(prior); return err })
			rec, err := s.read(false)
			a.NoError(err)
			a.NoError(<-sent)
			a.EqualValues(1, rec.metadata.Sequence)
		} else {
			// Same ID, sender, recipient and first sequence, now s2c.
			sent := asyncSend(func() error { _, err := s.wire.writeFrame(prior); return err })
			rec, err := c.read(true)
			a.ErrorIs(err, ErrRecordAuth)
			a.Zero(rec)
			a.NoError(<-sent)
			a.ErrorIs(c.send(chat, nil), ErrRetired)
		}
		c.interrupt()
		s.interrupt()
		first, second = second, first
	}
}

type blockedStream struct {
	net.Conn
	writing, reading chan struct{}
}

func (c blockedStream) Write(p []byte) (int, error) {
	close(c.writing)
	return c.Conn.Write(p)
}

func (c blockedStream) Read(p []byte) (int, error) {
	close(c.reading)
	return c.Conn.Read(p)
}

func TestRetirementInterruptsBothDirections(t *testing.T) {
	a := require.New(t)
	v, _ := confirmedNew(t, t.Context())
	l, _ := pipe(t)
	blocked := blockedStream{l, make(chan struct{}), make(chan struct{})}
	c, o := install(t, v, stream{blocked})
	out := c.out
	first := asyncSend(func() error { return c.send(chat, nil) })
	<-blocked.writing
	reader := func() error { _, err := c.read(false); return err }
	read := asyncSend(reader)
	<-blocked.reading
	next := asyncSend(func() error { return c.send(closeChat, nil) })
	queued := asyncSend(reader)
	o.revoke()
	a.Error(<-first)
	a.ErrorIs(<-next, ErrRetired)
	a.ErrorIs(<-read, ErrRetired)
	a.ErrorIs(<-queued, ErrRetired)
	a.Equal(interrupted, o.reason)
	a.Equal(1, o.releases)
	a.EqualValues(1, out.count)
	a.Nil(out.aead)
}

type failedWrite struct {
	net.Conn
	writes int
	n      int
	err    error
}

func (w *failedWrite) Write(p []byte) (int, error) {
	w.writes++
	if w.n < 0 {
		return len(p), w.err
	}
	return w.n, w.err
}

func TestUncertainWriteRetiresKeys(t *testing.T) {
	for _, tc := range []struct {
		n         int
		err, want error
	}{
		{0, nil, io.ErrShortWrite}, {0, io.ErrClosedPipe, io.ErrClosedPipe},
		{1, nil, io.ErrShortWrite}, {3, nil, io.ErrShortWrite},
		{5, io.ErrClosedPipe, io.ErrClosedPipe}, {-1, io.ErrClosedPipe, io.ErrClosedPipe},
	} {
		a := require.New(t)
		v, _ := confirmedNew(t, t.Context())
		l, _ := pipe(t)
		w := &failedWrite{Conn: l, n: tc.n, err: tc.err}
		c, o := install(t, v, stream{w})
		out, in := c.out, c.in
		a.ErrorIs(c.send(chat, nil), tc.want)
		a.EqualValues(1, out.count)
		a.NotZero(out.used)
		a.Nil(out.aead)
		a.Nil(in.aead)
		a.ErrorIs(c.send(closeChat, nil), ErrRetired)
		a.Equal(1, w.writes)
		a.Equal(1, o.releases)
		a.Equal(interrupted, o.reason)
	}
}

func TestBothKeyLimitsRetireConnection(t *testing.T) {
	for _, send := range []bool{false, true} {
		for _, limit := range []string{"count", "bytes"} {
			a := require.New(t)
			c, s := connected(t)
			target := s.in
			if send {
				target = c.out
			}
			if limit == "count" {
				target.count = maxRecords
			} else {
				target.used = maxBytes - 511
			}
			if send {
				a.ErrorIs(c.send(chat, nil), ErrRecordLimit)
				a.Nil(c.in)
				a.Nil(c.out)
			} else {
				done := asyncSend(func() error { return c.send(chat, nil) })
				got, err := s.read(false)
				a.ErrorIs(err, ErrRecordLimit)
				a.Zero(got)
				a.NoError(<-done)
				a.Nil(s.in)
				a.Nil(s.out)
			}
			a.Nil(target.aead)
		}
	}
}

func TestFailedRecordRetiresBothKeys(t *testing.T) {
	a := require.New(t)
	c, s := connected(t)
	raw, err := c.out.prepare(c.local, chat, nil, time.Now())
	a.NoError(err)
	wire, err := c.out.seal(raw)
	a.NoError(err)
	wire[len(wire)-1] ^= 1
	send := asyncSend(func() error { _, err := c.wire.writeFrame(wire); return err })
	rec, err := s.read(true)
	a.ErrorIs(err, ErrRecordAuth)
	a.Zero(rec)
	a.NoError(<-send)
	a.ErrorIs(s.send(chat, nil), ErrRetired)
	_, err = c.read(false)
	a.ErrorIs(err, io.EOF)
}
