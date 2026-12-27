package peer

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestReconnectPeerRejectsForeignPath(t *testing.T) {
	for _, test := range []string{"missing", "unbound", "service", "contact", "pair", "pin", "side", "expectation", "verifier", "read fault"} {
		t.Run(test, func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			dial, listen, id := searchPeers(t, viaBroker, true)
			dial.start(t, ctx, id, false)
			x := dial.prepare(t, ctx)
			path := testReconnectPath(x, directPolicy(listen.owner))
			m := path.match
			client, _ := relayMessages(t)
			var calls int
			in := reconnectPath{
				wire: client, from: brokerTransport, at: time.Now(),
				verify: func(context.Context, comparison) error {
					calls++
					return nil
				},
			}
			want := ErrAssociation
			switch test {
			case "missing":
				path.broker, path.match = false, nil
			case "unbound":
				m.origin.pair.order = nil
			case "service":
				m.origin.pair.service[0] ^= 1
			case "contact":
				m.origin.pair.contact[0] ^= 1
			case "pair":
				m.origin.pair.before.Number++
			case "pin":
				m.origin.pair.pin++
			case "side":
				m.side = listener
			case "expectation":
				path = path.withDigest([32]byte{})
				want = ErrPeerKeyMismatch
			case "verifier":
				in.verify = nil
				want = ErrVerification
			case "read fault":
				dial.owner.port = &blockedPeerRead{ledgerPort: dial.owner.port, err: io.EOF}
				want = ErrOwnerUnavailable
			}
			in.route = path
			_, d, err := x.reconnectPeer(in)
			a.ErrorIs(err, want)
			a.Zero(calls)
			a.Equal(retryStop, d.action)
			a.Empty(dial.owner.held)
			a.Empty(dial.owner.pending)
			a.Empty(client.(messagePipe).send)
		})
	}
}

func TestReconnectPeerListenerObservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		_, listen, id := searchPeers(t, viaRelay, false)
		listen.start(t, ctx, id, false)
		x := listen.prepare(t, ctx)
		time.Sleep(poolBudget - waitBudget)
		end, err := x.firstFrame(relayForward, time.Now())
		a.NoError(err)
		a.Equal(listen.search.clock.phaseEnd, end)
		time.Sleep(waitBudget)
		pool := newAdmission(initialBudgets())
		defer pool.shutdown()
		s := &slot{pool: pool, stage: waiting, deadline: end, err: context.DeadlineExceeded}
		for _, tc := range []struct {
			at   time.Time
			want attemptResult
		}{
			{end.Add(-time.Nanosecond), searchTransport},
			{end, searchElapsed},
			{end.Add(time.Nanosecond), searchElapsed},
		} {
			a.Equal(tc.want, x.peerResult(s, &legError{error: io.ErrClosedPipe, at: tc.at}))
		}
		a.Equal(searchTerminal, x.peerResult(s, ErrFrame))
		d, err := x.failRoute(searchTransport)
		a.NoError(err)
		a.Equal(retryEnterStable, d.action)
		a.Positive(d.delay)
	})
}

func TestReconnectPeerShutdownDuringClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		dial, listen, id := searchPeers(t, viaRelay, false)
		listen.start(t, ctx, id, false)
		y := listen.prepare(t, ctx)
		client, accept := relayMessages(t)
		pool := newAdmission(initialBudgets())
		w := &delayedCloseLeg{carrier: accept(), closing: make(chan struct{}), release: make(chan struct{})}
		done := asyncHandshake(y, w, directPolicy(dial.owner), pool, relayForward)
		synctest.Wait()
		a.NoError(client.Close())
		<-w.closing
		// Either cleanup path can own Close. The other may be in
		// sync.Once, so use the explicit signal for synchronization.
		pool.shutdown()
		close(w.release)
		result := <-done
		a.Equal(retryStop, result.next.action)
		a.ErrorIs(result.err, ErrShutdown)
		checkDrained(t, pool)
	})
}

type blockedPeerRead struct {
	ledgerPort
	err              error
	started, release chan struct{}
}

func (p *blockedPeerRead) Read(pin *peerpin.Revision, fn func(*peerstate.Ledger) error) error {
	if pin != nil {
		if p.err != nil {
			return p.err
		}
		close(p.started)
		<-p.release
	}
	return p.ledgerPort.Read(pin, fn)
}

func TestReconnectPeerWatchdogBeforePinRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		dial, listen, id := searchPeers(t, viaRelay, false)
		dial.start(t, ctx, id, false)
		x := dial.prepare(t, ctx)
		client, _ := relayMessages(t)
		port := &blockedPeerRead{ledgerPort: dial.owner.port, started: make(chan struct{}), release: make(chan struct{})}
		dial.owner.port = port
		done := asyncHandshake(x, client, directPolicy(listen.owner), nil, relayJoin)
		<-port.started
		time.Sleep(waitBudget)
		// The timer must release the leg without acquiring the book.
		select {
		case <-client.(messagePipe).done:
		case <-time.After(time.Second):
			close(port.release)
			t.Fatal("pin read blocked watchdog")
		}
		a.Empty(client.(messagePipe).send)
		close(port.release)
		r := <-done
		a.ErrorIs(r.err, ErrDiscoveryDeadline)
		a.Equal(retryNextIndex, r.next.action)
		a.Empty(dial.owner.held)
	})
}

func TestReconnectPeerKCPErrorClassification(t *testing.T) {
	a := require.New(t)
	w, _ := kcpStreams(t)
	conn := w.(stream).Conn
	a.NoError(conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond)))
	_, err := w.readFrame(exactFrame(serverSize))
	a.ErrorIs(err, ErrIdle)
	a.True(transportError(err))
	a.NoError(conn.SetReadDeadline(time.Time{}))
	a.NoError(w.Close())
	_, err = w.readFrame(exactFrame(serverSize))
	// KCP and the UDP path both wake their own blocked readers.
	a.True(errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed))
	a.True(transportError(err))
}

func TestReconnectPeerPendingHelloExpiry(t *testing.T) {
	for _, block := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
			defer cancel()
			dial, listen, id := searchPeers(t, viaRelay, false)
			listen.start(t, ctx, id, false)
			y := listen.prepare(t, ctx)
			pool := newAdmission(initialBudgets())
			defer pool.shutdown()
			if block {
				for range cap(pool.workers) {
					pool.workers <- struct{}{}
				}
			}
			c, s := net.Pipe()
			defer func() { _ = c.Close() }()
			hello, first, err := startHello()
			a.NoError(err)
			defer hello.discard()
			done := asyncHandshake(y, stream{s}, directPolicy(dial.owner), pool, relayForward)
			a.NoError(writeFrame(stream{c}, first))
			synctest.Wait()
			listen.owner.book.mu.Lock()
			stage := listen.search.clock.stage
			listen.owner.book.mu.Unlock()
			a.Equal(handedToPeer, stage)
			out := <-done
			a.Error(out.err)
			a.Equal(retryEnterStable, out.next.action)
			a.Equal(dialer, out.next.side)
			a.Positive(out.next.delay)
			if block {
				for range cap(pool.workers) {
					<-pool.workers
				}
			}
			checkDrained(t, pool)
		})
	}
}
