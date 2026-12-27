package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func (p *searchPeer) advance(t *testing.T, ctx context.Context, count int) {
	t.Helper()
	a := require.New(t)
	for i := range count {
		x := p.prepare(t, ctx)
		d, err := x.failRoute(searchOccupied)
		a.NoError(err)
		a.Equal(retryNextIndex, d.action)
		a.Equal(byte(i+1), d.index)
		a.Empty(p.owner.held)
		a.Empty(p.owner.pending)
		p.action = d
	}
}

type countedLeg struct {
	carrier
	closes atomic.Int32
}

func (c *countedLeg) Close() error {
	c.closes.Add(1)
	return c.carrier.Close()
}

func TestReconnectPeerWatchdog(t *testing.T) {
	for _, tc := range []struct {
		name                string
		side                role
		index               int
		queue               time.Duration
		delayed, blockWrite bool
		action              retryAction
		next                byte
	}{
		{"dial write", dialer, 0, 0, false, true, retryNextIndex, 1},
		{"dial read", dialer, 1, time.Second, false, false, retryNextIndex, 2},
		{"dial last", dialer, 2, 0, false, false, retryEnterStable, 0},
		{"dial late worker", dialer, 0, waitBudget, false, false, retryNextIndex, 1},
		{"dial phase equality", dialer, 1, 0, true, false, retryEnterStable, 0},
		{"listen read", listener, 1, time.Second, false, false, retryFromZero, 0},
		{"listen last", listener, 2, 0, false, false, retryFromZero, 0},
		{"listen late worker", listener, 2, waitBudget, false, false, retryFromZero, 0},
		{"listen phase equality", listener, 1, 0, true, false, retryEnterStable, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
				defer cancel()
				p, other, id := searchPeers(t, viaRelay, false)
				from := relayJoin
				if tc.side == listener {
					p, other, from = other, p, relayForward
				}
				p.start(t, ctx, id, false)
				before := p.search.clock.phaseEnd
				p.advance(t, ctx, tc.index)
				x := p.prepare(t, ctx)
				pool := newAdmission(initialBudgets())
				defer pool.shutdown()
				client, _ := relayMessages(t)
				w := &countedLeg{carrier: client}
				if tc.blockWrite {
					a.NoError(writeFrame(w, []byte{1}))
				}
				if tc.delayed {
					time.Sleep(poolBudget - waitBudget)
				}
				at := time.Now()
				time.Sleep(tc.queue)
				r := driveReconnect(x, w, directPolicy(other.owner), pool, from, at)
				a.Error(r.err)
				a.Equal(int32(1), w.closes.Load())
				a.Equal(waitBudget, time.Since(at))
				a.Equal(tc.action, r.next.action)
				a.Equal(tc.next, r.next.index)
				if tc.action == retryEnterStable {
					a.Equal(stableBudget, r.next.remaining)
					a.Equal(stablePhase, r.next.phase)
				} else {
					a.Equal(before, p.search.clock.phaseEnd)
					a.Equal(time.Until(before), r.next.remaining)
				}
				if tc.delayed {
					a.Zero(r.next.delay)
				}
				if tc.action == retryFromZero {
					a.GreaterOrEqual(r.next.delay, 250*time.Millisecond)
					a.LessOrEqual(r.next.delay, 300*time.Millisecond)
				}
				a.Empty(p.owner.held)
				a.Empty(p.owner.pending)
				checkDrained(t, pool)
				state := *p.search.clock
				a.Zero(p.search.clock.alarm(p.action.ticket, time.Now().Add(time.Hour)))
				a.Equal(state, *p.search.clock)
			})
		})
	}
}

func TestReconnectPeerAdmissionShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		dial, listen, id := searchPeers(t, viaRelay, false)
		listen.start(t, ctx, id, false)
		x := listen.prepare(t, ctx)
		pool := newAdmission(initialBudgets())
		client, _ := relayMessages(t)
		w := &countedLeg{carrier: client}
		done := make(chan reconnectResult, 1)
		go func() { done <- driveReconnect(x, w, directPolicy(dial.owner), pool, relayForward, time.Now()) }()
		synctest.Wait()
		a.Len(pool.waiting, 1)
		pool.shutdown()
		r := <-done
		a.ErrorIs(r.err, ErrShutdown)
		a.Equal(retryStop, r.next.action)
		a.Equal(int32(1), w.closes.Load())
		checkDrained(t, pool)
	})
}

type delayedCloseLeg struct {
	carrier
	closing, release chan struct{}
}

func (w *delayedCloseLeg) Close() error {
	close(w.closing)
	<-w.release
	return w.carrier.Close()
}

func TestReconnectPeerDelayedTeardown(t *testing.T) {
	for _, what := range []string{"eof", "watchdog", "cancel", "malformed"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				dial, listen, id := searchPeers(t, viaRelay, false)
				dial.start(t, ctx, id, false)
				dial.advance(t, ctx, 1)
				child, stop := context.WithCancel(ctx)
				defer stop()
				x := dial.prepare(t, child)
				client, accept := relayMessages(t)
				w := &delayedCloseLeg{client, make(chan struct{}), make(chan struct{})}
				server := accept()
				done := make(chan reconnectResult, 1)
				go func() { done <- driveReconnect(x, w, directPolicy(listen.owner), nil, relayJoin, time.Now()) }()
				_, err := server.readFrame(exactFrame(clientSize))
				a.NoError(err)
				switch what {
				case "watchdog":
					time.Sleep(waitBudget)
				case "malformed":
					a.NoError(writeFrame(server, []byte{1}))
				default:
					a.NoError(server.Close())
				}
				<-w.closing
				if what == "cancel" {
					stop()
				}
				time.Sleep(waitBudget + time.Second)
				synctest.Wait()
				q := dial.search
				a.Same(x, q.prepared)
				a.True(q.clock.current(dial.action.ticket))
				close(w.release)
				r := <-done
				switch what {
				case "eof":
					a.ErrorIs(r.err, io.ErrClosedPipe)
					a.Equal(retryFromZero, r.next.action)
				case "watchdog":
					a.ErrorIs(r.err, ErrDiscoveryDeadline)
					a.Equal(retryNextIndex, r.next.action)
				case "cancel":
					a.ErrorIs(r.err, context.Canceled)
					a.Equal(retryStop, r.next.action)
				case "malformed":
					a.ErrorIs(r.err, ErrFrame)
					a.Equal(retryStop, r.next.action)
				}
				a.Nil(q.prepared)
				a.Empty(dial.owner.held)
			})
		})
	}
}

func TestReconnectPeerTransportErrors(t *testing.T) {
	a := require.New(t)
	wrap := func(err error) error { return fmt.Errorf("carrier: %w", err) }
	for _, err := range []error{
		wrap(io.ErrClosedPipe), wrap(io.ErrUnexpectedEOF), io.ErrShortWrite,
		wrap(net.ErrClosed), &net.OpError{Op: "read", Err: syscall.ECONNRESET},
		wrap(os.ErrDeadlineExceeded), errors.Join(ErrIdle, wrap(os.ErrDeadlineExceeded)),
	} {
		a.True(transportError(err))
	}
	for _, err := range []error{
		wrap(ErrFrame), ErrVerification, errors.Join(ErrFrame, io.EOF),
		&net.OpError{Op: "read", Err: errors.Join(ErrFrame, io.ErrClosedPipe)},
		errors.Join(ErrIdle, wrap(errors.Join(ErrFrame, os.ErrDeadlineExceeded))),
		wrap(errors.Join(ErrVerification, net.ErrClosed)),
	} {
		a.False(transportError(err))
	}
}

func TestReconnectPeerOwnsPreparedSetup(t *testing.T) {
	for _, what := range []string{"missing", "canceled", "nil", "wrong event", "duplicate"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			dial, listen, id := searchPeers(t, viaRelay, false)
			dial.start(t, ctx, id, false)
			child, stop := context.WithCancel(ctx)
			defer stop()
			x := dial.prepare(t, child)
			q := dial.search
			no, err := q.report(dial.action.ticket, searchMissing)
			a.NoError(err)
			a.Zero(no)
			a.Same(x, dial.owner.held[id])
			if what == "canceled" {
				stop()
			}
			switch what {
			case "nil":
				_, d, err := x.reconnectPeer(reconnectPath{})
				a.ErrorIs(err, ErrState)
				a.Equal(retryStop, d.action)
			case "wrong event":
				client, _ := relayMessages(t)
				r := driveReconnect(x, client, directPolicy(listen.owner), nil, brokerTransport, time.Now())
				a.ErrorIs(r.err, ErrRouting)
				a.Equal(retryStop, r.next.action)
			case "duplicate":
				client, accept := relayMessages(t)
				server := accept()
				done := make(chan reconnectResult, 1)
				go func() { done <- driveReconnect(x, client, directPolicy(listen.owner), nil, relayJoin, time.Now()) }()
				_, err := server.readFrame(exactFrame(clientSize))
				a.NoError(err)
				other, _ := relayMessages(t)
				leg := &countedLeg{carrier: other}
				r := driveReconnect(x, leg, directPolicy(listen.owner), nil, relayJoin, time.Now())
				a.ErrorIs(r.err, ErrState)
				a.Equal(int32(1), leg.closes.Load())
				_, err = x.failRoute(searchMissing)
				a.ErrorIs(err, ErrState)
				dial.owner.book.mu.Lock()
				held := dial.owner.held[id]
				dial.owner.book.mu.Unlock()
				a.Same(x, held)
				a.NoError(server.Close())
				r = <-done
				a.ErrorIs(r.err, io.ErrClosedPipe)
				a.Equal(retryFromZero, r.next.action)
			default:
				d, err := x.failRoute(searchMissing)
				if what == "canceled" {
					a.ErrorIs(err, context.Canceled)
					a.Equal(retryStop, d.action)
				} else {
					a.NoError(err)
					a.Equal(retryNextIndex, d.action)
					dial.action = d
					next := dial.prepare(t, ctx)
					a.Same(next, dial.owner.held[id])
					_, err = x.failRoute(searchTerminal)
					a.ErrorIs(err, ErrState)
					a.Same(next, dial.owner.held[id])
					_, err = next.failRoute(searchTerminal)
					a.NoError(err)
				}
			}
			a.Empty(dial.owner.pending)
			a.Empty(dial.owner.held)
			a.Nil(q.prepared)
		})
	}
}
