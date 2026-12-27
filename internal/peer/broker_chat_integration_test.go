//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Exercise the two serial drivers over framed streams. The broker tests
// cover KCP, simultaneous registrations and the original packet queues.
type brokerPeerWire struct {
	net.Conn
	failReset bool
	writes    atomic.Int32
}

func (w *brokerPeerWire) SetDeadline(end time.Time) error {
	if end.IsZero() && w.failReset {
		return io.ErrClosedPipe
	}
	return w.Conn.SetDeadline(end)
}

func (w *brokerPeerWire) Write(buf []byte) (int, error) {
	w.writes.Add(1)
	return w.Conn.Write(buf)
}

type brokerResult struct {
	chat V3TestBrokerChat
	err  error
}

type brokerPeerExchange struct {
	left, right            brokerPeerFixture
	dial, listen           V3TestPeerOrder
	client, server         *brokerPeerWire
	initial, incoming      V3TestBrokerMatch
	dialCalls, listenCalls atomic.Int32
}

func brokerStreamPair(t *testing.T, variant string) *brokerPeerExchange {
	t.Helper()
	left := brokerPeerWithPairing(t, variant == "pair" || variant == "pair dial")
	right := brokerPeerWithPairing(t, variant == "pair" || variant == "pair listen")
	return brokerStreamBetween(t, variant, left, right)
}

func brokerStreamBetween(t *testing.T, variant string, left, right brokerPeerFixture) *brokerPeerExchange {
	t.Helper()
	a := require.New(t)
	x := &brokerPeerExchange{left: left, right: right}
	ctx := brokerPeerCtx(t)
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	x.client, x.server = &brokerPeerWire{Conn: c}, &brokerPeerWire{Conn: s}
	wantListener, wantDialer := x.right.id, x.left.id
	switch variant {
	case "wrong listener":
		wantListener = freshKey(t).Identity()
	case "wrong dialer":
		wantDialer = freshKey(t).Identity()
	case "dial handoff":
		x.client.failReset = true
	case "listen handoff":
		x.server.failReset = true
	case "known":
		_, err := x.left.store.Pins.Commit(ctx, x.left.pin(t), wantListener)
		a.NoError(err)
		_, err = x.right.store.Pins.Commit(ctx, x.right.pin(t), wantDialer)
		a.NoError(err)
		wantListener, wantDialer = attest.PublicIdentity{}, attest.PublicIdentity{}
	}
	x.dial, x.initial = x.left.ticket(t, ctx, dialer, wantListener, func(ctx context.Context, v V3TestBrokerComparison) error {
		x.dialCalls.Add(1)
		if v.Local != x.left.id || v.Role != V3TestBrokerDial || v.Candidate != x.right.id || v.Pinned != (variant == "known") {
			return ErrVerification
		}
		switch variant {
		case "dial refusal":
			return ErrVerification
		case "concurrent enrollment":
			// Reenter the actual store while the user is deciding.
			before, err := x.left.store.Pins.Snapshot(ctx)
			if err != nil {
				return err
			}
			_, err = x.left.store.Pins.Commit(ctx, before, v.Candidate)
			return err
		case "stale during prompt":
			b := x.left.peers.owner.book
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.invalidate(v.Candidate, nil)
		}
		return nil
	})
	x.listen, x.incoming = x.right.ticket(t, ctx, listener, wantDialer, func(ctx context.Context, v V3TestBrokerComparison) error {
		x.listenCalls.Add(1)
		if v.Local != x.right.id || v.Role != V3TestBrokerListen || v.Candidate != x.left.id || v.Pinned != (variant == "known") {
			return ErrVerification
		}
		switch variant {
		case "listen refusal":
			return ErrVerification
		case "cancel":
			x.listen.Cancel()
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	return x
}

func testBrokerStream(m V3TestBrokerMatch, remote netip.AddrPort, wire net.Conn, handoff time.Time) (brokerStream, error) {
	a, err := m.association(role(m.Role))
	if err != nil {
		return brokerStream{}, err
	}
	return brokerStream{wire: stream{wire}, start: handoff, path: brokerPath(remote, true, a)}, nil
}

func (x *brokerPeerExchange) startServer(t *testing.T) <-chan brokerResult {
	t.Helper()
	a := require.New(t)
	m, err := x.listen.bind(x.incoming, listener)
	a.NoError(err)
	server, err := testBrokerStream(m, netip.MustParseAddrPort("192.0.2.10:81"), x.server, time.Now())
	a.NoError(err)
	done := make(chan brokerResult, 1)
	go func() {
		q := x.listen.q
		pool := newAdmission(initialBudgets())
		result, err := q.accept(pool, server)
		q.finish()
		pool.shutdown()
		done <- brokerResult{result, err}
	}()
	return done
}

func (x *brokerPeerExchange) exchange(t *testing.T, what string) (brokerResult, brokerResult) {
	t.Helper()
	a := require.New(t)
	server := x.startServer(t)
	remote := netip.MustParseAddrPort("198.51.100.2:99")
	var alias V3TestBrokerStream
	open := func(_ context.Context, m V3TestBrokerMatch) (V3TestBrokerStream, error) {
		handoff := time.Now()
		switch what {
		case "late":
			handoff = handoff.Add(-waitBudget)
		case "crossed":
			m.Reference[3]++
		case "lost expectation":
			m.Expected = attest.PublicIdentity{}
		case "other owner":
			m.owner = x.right.peers.mark
		}
		s, err := testBrokerStream(m, remote, x.client, handoff)
		if err != nil {
			return V3TestBrokerStream{}, err
		}
		alias = V3TestBrokerStream{stream: &s, spent: new(atomic.Bool)}
		a.ErrorIs(alias.Probe(true, time.Now().Add(time.Second)), ErrAssociation)
		return alias, nil
	}
	c, err := x.dial.Dial(x.initial, remote, open)
	a.ErrorIs(alias.Close(), ErrAssociation)
	a.ErrorIs(alias.Probe(false, time.Now()), ErrAssociation)
	_, again := x.dial.Dial(x.initial, remote, open)
	a.ErrorIs(again, ErrAssociation)
	select {
	case s := <-server:
		return brokerResult{c, err}, s
	case <-time.After(12 * time.Second):
		t.Fatal("server did not stop")
		return brokerResult{}, brokerResult{}
	}
}

func TestBrokerPeerStream(t *testing.T) {
	for _, what := range []string{"first", "known", "wrong listener", "wrong dialer", "dial refusal", "listen refusal", "cancel", "concurrent enrollment", "stale during prompt", "late", "crossed", "lost expectation", "other owner", "dial handoff", "listen handoff"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			x := brokerStreamPair(t, what)
			c, s := x.exchange(t, what)
			defer c.chat.Interrupt()
			defer s.chat.Interrupt()
			client, server := x.left.pin(t), x.right.pin(t)
			a.Empty(x.left.peers.pending)
			a.Empty(x.right.peers.pending)
			switch what {
			case "first", "known":
				a.NoError(c.err)
				a.NoError(s.err)
				a.True(c.chat.SameSession(s.chat))
				a.Equal(x.right.id, client.Identity)
				a.Equal(x.left.id, server.Identity)
				a.Equal(int32(1), x.dialCalls.Load())
				a.Equal(int32(1), x.listenCalls.Load())
				x.dial.Cancel()
				x.listen.Cancel()
				for _, v := range []V3TestBrokerChat{c.chat, s.chat} {
					a.Nil(v.r.pair)
					_, err := v.r.pair.ask(establishPair)
					a.ErrorIs(err, ErrPairState)
					_, err = v.r.pair.receive([]byte{1})
					a.ErrorIs(err, ErrPairState)
					a.True(v.r.attached.firstChat())
				}
				sent := asyncSend(func() error { return c.chat.Send([]byte("hello")) })
				data, err := s.chat.Receive()
				a.NoError(err)
				a.NoError(<-sent)
				a.Equal("hello", string(data))
				sent = asyncSend(func() error { return s.chat.Send([]byte("reply")) })
				data, err = c.chat.Receive()
				a.NoError(err)
				a.NoError(<-sent)
				a.Equal("reply", string(data))
				c.chat.Interrupt()
				_, err = s.chat.Receive()
				a.Error(err)
				a.NotErrorIs(err, ErrPeerClose)
				for _, p := range []brokerPeerFixture{x.left, x.right} {
					l := localState(t, p.peers.owner)
					row := l.Sessions[peerstate.ID(c.chat.id)]
					a.NotNil(row)
					a.Equal(peerstate.Detached, row.State)
					a.Zero(row.Generation)
					a.Zero(row.Pool)
				}
			case "listen handoff", "dial handoff":
				bad, owner := c, x.left
				if what == "listen handoff" {
					bad, owner = s, x.right
				}
				a.ErrorIs(bad.err, io.ErrClosedPipe)
				a.Zero(bad.chat)
				l := localState(t, owner.peers.owner)
				a.Len(l.Sessions, 1)
				for _, row := range l.Sessions {
					a.Equal(peerstate.Detached, row.State)
				}
				a.Equal(x.right.id, client.Identity)
				a.Equal(x.left.id, server.Identity)
			default:
				a.Error(c.err)
				a.Error(s.err)
				a.Zero(c.chat)
				a.Zero(s.chat)
				a.Zero(server.Number)
				a.Empty(localState(t, x.left.peers.owner).Sessions)
				a.Empty(localState(t, x.right.peers.owner).Sessions)
				switch what {
				case "wrong dialer", "listen refusal", "cancel":
					a.Equal(x.right.id, client.Identity)
					a.Equal(int32(1), x.dialCalls.Load())
					a.Equal(int32(2), x.client.writes.Load())
					if what == "wrong dialer" {
						a.Zero(x.listenCalls.Load())
						a.ErrorIs(s.err, ErrPeerKeyMismatch)
					} else {
						a.Equal(int32(1), x.listenCalls.Load())
						a.ErrorIs(s.err, ErrVerification)
					}
				case "late", "crossed", "lost expectation", "other owner":
					a.Zero(x.client.writes.Load())
					a.Zero(client.Number)
					a.Zero(x.dialCalls.Load())
					a.Zero(x.listenCalls.Load())
					if what == "late" {
						a.ErrorIs(c.err, context.DeadlineExceeded)
					} else {
						a.ErrorIs(c.err, ErrAssociation)
					}
				default:
					a.Equal(int32(1), x.client.writes.Load())
					a.Zero(x.listenCalls.Load())
					if what == "concurrent enrollment" {
						a.ErrorIs(c.err, ErrPinChanged)
						a.Equal(x.right.id, client.Identity)
						a.NoError(x.left.peers.owner.fault)
					} else {
						a.Zero(client.Number)
					}
					switch what {
					case "wrong listener":
						a.ErrorIs(c.err, ErrPeerKeyMismatch)
						a.Zero(x.dialCalls.Load())
					case "stale during prompt":
						a.ErrorIs(c.err, ErrPairStale)
					case "dial refusal":
						a.True(errors.Is(c.err, ErrVerification))
					}
				}
			}
		})
	}
}

func TestBrokerPeerFirstChatRefusals(t *testing.T) {
	for _, variant := range []string{"first", "pair"} {
		t.Run(variant, func(t *testing.T) { testBrokerRefusals(t, variant) })
	}
}

func testBrokerRefusals(t *testing.T, variant string) {
	t.Helper()
	const id = sessionID("ABCDEFGHIJKLMNOPQRSTUVWX")
	g := generation{42}
	for _, tc := range []struct {
		name string
		req  request
		want reason
	}{
		{"one sided", request{mode: wantNew, generation: g}, pairingMismatch},
		{"recover", request{mode: wantRecovery}, recoveryDeclined},
		{"recover mismatch", request{mode: wantRecovery, generation: g}, recoveryDeclined},
		{"continue", request{mode: continueOnly, id: id, generation: g}, pairingMismatch},
		{"either", request{mode: continueOrNew, id: id, generation: g}, pairingMismatch},
		{"fallback", request{mode: wantFallback, id: id, generation: g}, pairingMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			x := brokerStreamPair(t, variant)
			done := x.startServer(t)
			w := stream{x.client}
			a.NoError(w.SetDeadline(time.Now().Add(5 * time.Second)))
			p, first, err := testPolicy(x.left.store.Key, x.right.id).start(x.dial.q.x.ctx)
			a.NoError(err)
			defer p.discard()
			a.NoError(writeFrame(w, first))
			v, err := authenticateServer(w, p)
			a.NoError(err)
			defer v.h.discard()
			auth, err := v.initiate(tc.req)
			a.NoError(err)
			a.NoError(writeFrame(w, auth))
			reply, err := readAuth(w, confirm)
			a.NoError(err)
			got, err := v.h.open(confirm, reply)
			a.NoError(err)
			a.Equal(decision{outcome: stop, reason: tc.want}, got.decision)
			result := <-done
			a.ErrorIs(result.err, ErrOutcome)
			a.Zero(result.chat)
			a.Equal(x.left.id, x.right.pin(t).Identity)
			a.True(x.listen.q.x.resolved)
			a.Equal(tc.req.generation, x.listen.q.x.received)
			a.Empty(localState(t, x.right.peers.owner).Sessions)
			a.Empty(x.right.peers.owner.held)
			a.Empty(x.right.peers.owner.pending)
		})
	}
}
