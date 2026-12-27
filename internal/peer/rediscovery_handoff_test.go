package peer

import (
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func pipeCarriers(t *testing.T) (carrier, carrier) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	return stream{a}, stream{b}
}

func asyncHandshake(x *setup, w carrier, opt directOptions, pool *admission, from firstFrameOrigin) <-chan reconnectResult {
	out := make(chan reconnectResult, 1)
	at := time.Now()
	go func() { out <- driveReconnect(x, w, opt, pool, from, at) }()
	return out
}

func TestReconnectPeerHandoffOutlivesDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name            string
		service         retryService
		deny, interrupt bool
	}{
		{"stable success", viaBroker, false, false},
		{"stable verifier rejection", viaBroker, true, false},
		{"stable transport loss", viaBroker, false, true},
		{"pool success", viaRelay, false, false},
		{"pool verifier rejection", viaRelay, true, false},
		{"pool transport loss", viaRelay, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
				defer cancel()
				dial, listen, id := searchPeers(t, tc.service, true)
				dial.start(t, ctx, id, false)
				listen.start(t, ctx, id, false)
				x, y := dial.prepare(t, ctx), listen.prepare(t, ctx)
				client, server := pipeCarriers(t)
				pool := newAdmission(initialBudgets())
				defer pool.shutdown()
				from, to := brokerTransport, brokerTransport
				wait := make(chan waitResult, 1)
				if tc.service == viaBroker {
					go func() { wait <- listen.search.awaitShared() }()
				} else {
					from, to = relayJoin, relayForward
				}
				opt := directPolicy(listen.owner)
				entered, release := make(chan struct{}), make(chan struct{})
				opt.verify = func(ctx context.Context, c comparison) error {
					close(entered)
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-release:
					}
					if tc.deny {
						return io.EOF // still a verification failure
					}
					return directPolicy(listen.owner).verify(ctx, c)
				}
				end := dial.search.clock.phaseEnd
				time.Sleep(time.Until(end) - time.Nanosecond)
				left := asyncHandshake(x, client, opt, nil, from)
				right := asyncHandshake(y, server, directPolicy(dial.owner), pool, to)
				<-entered
				time.Sleep(waitBudget + time.Second)
				synctest.Wait()
				a.Equal(handedToPeer, dial.search.clock.stage)
				if tc.service == viaBroker {
					select {
					case <-wait:
						t.Fatal("timely unresolved handshake interrupted at discovery expiry")
					default:
					}
				} else {
					a.Equal(handedToPeer, listen.search.clock.stage)
				}
				if tc.interrupt {
					a.NoError(client.Close())
				}
				close(release)
				d, l := <-left, <-right
				checkDrained(t, pool)
				if tc.deny || tc.interrupt {
					a.Error(d.err)
					a.Error(l.err)
					if tc.deny {
						a.ErrorIs(d.err, ErrVerification)
						a.Equal(retryStop, d.next.action)
					} else if tc.service == viaRelay {
						a.Equal(retryEnterStable, d.next.action)
					} else {
						a.Equal(retryStop, d.next.action)
					}
					if tc.service == viaBroker {
						a.Equal(waitInterrupted, <-wait)
					}
					a.Empty(dial.owner.held)
					a.Empty(listen.owner.held)
					return
				}
				a.NoError(d.err)
				a.NoError(l.err)
				d.interrupt()
				l.interrupt()
				a.Equal(retryAttached, d.next.action)
				if tc.service == viaBroker {
					a.Equal(waitAttached, <-wait)
				} else {
					a.Equal(retryAttached, l.next.action)
				}
			})
		})
	}
}

type lostReconnectConfirm struct {
	carrier
	published <-chan struct{}
	reads     int
}

func (w *lostReconnectConfirm) readFrame(accept func(int) bool) ([]byte, error) {
	raw, err := w.carrier.readFrame(accept)
	w.reads++
	if w.reads == 3 && err == nil {
		// Lose the complete frame in transit. The listener only
		// learns about the lost carrier after its local publication.
		<-w.published
		return nil, io.ErrUnexpectedEOF
	}
	return raw, err
}

func TestReconnectPeerLostConfirmAfterRoleReversal(t *testing.T) {
	for _, what := range []string{"continue", "listener missing", "dialer missing"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
				defer cancel()
				dial, listen, id := searchPeers(t, viaBroker, true)
				old := peerstate.ID(id)
				switch what {
				case "dialer missing":
					loseData(t, dial.owner, id)
				case "listener missing":
					loseData(t, listen.owner, id)
				}
				dial.start(t, ctx, id, false)
				listen.start(t, ctx, id, false)
				limit := dial.search.clock.phaseEnd
				prior := localState(t, dial.owner).Sessions[old]
				pool := newAdmission(initialBudgets())
				defer pool.shutdown()
				run := func(lose bool) (reconnectResult, reconnectResult) {
					x := dial.prepare(t, ctx)
					y, err := listen.selection.shared.prepare(ctx, false)
					a.NoError(err)
					client, server := pipeCarriers(t)
					published := make(chan struct{})
					if lose {
						client = &lostReconnectConfirm{carrier: client, published: published}
					}
					left := asyncHandshake(x, client, directPolicy(listen.owner), nil, brokerTransport)
					right := asyncHandshake(y, server, directPolicy(dial.owner), pool, brokerTransport)
					l := <-right
					close(published)
					d := <-left
					checkDrained(t, pool)
					dial.action = d.next
					time.Sleep(d.next.delay)
					a.Equal(limit, dial.search.clock.phaseEnd)
					return d, l
				}
				d, l := run(true)
				a.ErrorIs(d.err, io.ErrUnexpectedEOF)
				a.Equal(retrySameRoute, d.next.action)
				a.NoError(l.err)
				a.Equal(waitAttached, listen.search.awaitShared())
				a.Equal(*prior, *localState(t, dial.owner).Sessions[old])
				a.Equal(peerstate.Listener, prior.LastRole)
				owner := localState(t, listen.owner).Sessions[peerstate.ID(l.id)]
				a.Equal(peerstate.Listener, owner.LastRole)
				a.True(owner.Pool != prior.Pool)
				a.True(owner.Pool != (peerstate.Root{}))

				// While the first attachment is live a verified request
				// receives encrypted Busy even after the wait completed.
				x, y := run(false)
				for _, v := range []reconnectResult{x, y} {
					a.ErrorIs(v.err, peerstate.ErrBusy)
					a.Equal(busy, v.outcome)
					a.Empty(v.id)
				}
				a.Equal(retryBusy, x.next.action)
				l.interrupt()
				if what == "continue" {
					listen.last = l.records
					listen.start(t, ctx, id, false)
				}
				x, y = run(false)
				if what == "continue" {
					a.NoError(x.err)
					a.NoError(y.err)
					defer x.interrupt()
					defer y.interrupt()
					a.Equal(waitAttached, listen.search.awaitShared())
					a.Equal(retryAttached, x.next.action)
					a.Equal(id, x.id)
					a.Equal(id, y.id)
					fresh := localState(t, dial.owner).Sessions[old]
					a.True(fresh.Pool == localState(t, listen.owner).Sessions[old].Pool)
					a.True(fresh.Pool != prior.Pool && fresh.Pool != owner.Pool)
					return
				}
				a.Equal(retryStop, x.next.action)
				a.ErrorIs(x.err, ErrOutcome)
				a.ErrorIs(y.err, ErrOutcome)
				a.Equal(stop, x.outcome)
				a.Empty(x.id)
				state := localState(t, listen.owner)
				a.Len(state.Sessions, 2)
				a.Equal(peerstate.ID(l.id), state.Sessions[old].ReplacedBy)
				a.True(state.Sessions[old].Pool == (peerstate.Root{}))
				a.Equal(*prior, *localState(t, dial.owner).Sessions[old])
			})
		})
	}
}

// The other endpoint starts an ordinary New. It cannot know which
// chats, if any, are waiting on this standing listener.
func newOnShared(t *testing.T, ctx context.Context, dial, listen *searchPeer, pool *admission, wrap func(carrier) carrier) (<-chan connectedResult, <-chan reconnectResult) {
	t.Helper()
	a := require.New(t)
	x, err := dial.owner.begin(ctx, dialer, "", false)
	a.NoError(err)
	y, err := listen.selection.shared.prepare(ctx, false)
	a.NoError(err)
	client, server := pipeCarriers(t)
	if wrap != nil {
		server = wrap(server)
	}
	right := asyncHandshake(y, server, directPolicy(dial.owner), pool, brokerTransport)
	left := make(chan connectedResult, 1)
	go func() {
		left <- runNewOnShared(x, client.(stream), directPolicy(listen.owner))
	}()
	return left, right
}

func runNewOnShared(x *setup, client stream, opt directOptions) connectedResult {
	defer func() { _ = x.abandon() }()
	pending, first, err := opt.policy(x).start(x.ctx)
	if err != nil {
		return connectedResult{err: err}
	}
	defer pending.discard()
	end, _ := x.ctx.Deadline()
	v, err := directResponder(pending, client.Conn, first, time.Now(), end)
	if err != nil {
		return connectedResult{err: err}
	}
	defer v.h.discard()
	r, err := x.dialVerified(v, client, opt)
	return connectedResult{r, err}
}

func TestReconnectPeerSharedInterleave(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		first, l, id := searchPeers(t, viaBroker, true)
		drop, old := directChat(t, first.owner, l.owner, "")
		secondID := old.attached.id
		drop.interrupt()
		old.interrupt()
		second := &searchPeer{owner: first.owner, selection: first.selection, last: drop}
		r := &searchPeer{owner: l.owner, selection: l.selection, last: old}
		pool := newAdmission(initialBudgets())
		defer pool.shutdown()
		type run struct {
			closeGate chan struct{}
			out, in   <-chan reconnectResult
		}
		begin := func(d, l *searchPeer, id sessionID) run {
			d.start(t, ctx, id, false)
			l.start(t, ctx, id, false)
			go l.search.awaitShared()
			x, y := d.prepare(t, ctx), l.prepare(t, ctx)
			client, server := pipeCarriers(t)
			p := directPolicy(l.owner)
			started, gate := make(chan struct{}), make(chan struct{})
			p.verify = func(ctx context.Context, c comparison) error {
				close(started)
				select {
				case <-gate:
					return directPolicy(l.owner).verify(ctx, c)
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			out := asyncHandshake(x, client, p, nil, brokerTransport)
			in := asyncHandshake(y, server, directPolicy(d.owner), pool, brokerTransport)
			<-started
			return run{gate, out, in}
		}
		one := begin(first, l, id)
		time.Sleep(10 * time.Second)
		two := begin(second, r, secondID)
		time.Sleep(stableBudget - 9*time.Second)
		synctest.Wait()
		a.Empty(l.owner.held)
		a.Len(l.owner.listeners.waits, 2)
		a.Len(l.owner.listeners.hellos, 2)
		a.Nil(l.search.wait.bound)
		a.Nil(r.search.wait.bound)
		a.True(time.Now().After(l.search.wait.end))
		a.True(time.Now().Before(r.search.wait.end))

		check := func(q run, want sessionID, wait *listenerWait) {
			close(q.closeGate)
			out, in := <-q.out, <-q.in
			a.NoError(out.err)
			a.NoError(in.err)
			a.Equal(want, out.id)
			a.Equal(want, in.id)
			a.Equal(waitAttached, wait.result)
			defer out.interrupt()
			defer in.interrupt()
			sent := make(chan error, 1)
			go func() { sent <- out.send(chat, []byte("right history")) }()
			data, err := in.read(false)
			a.NoError(<-sent)
			a.NoError(err)
			a.Equal("right history", string(data.data))
		}
		check(two, secondID, r.search.wait)
		from, to := newOnShared(t, ctx, first, l, pool, nil)
		fresh, accepted := <-from, <-to
		a.NoError(fresh.err)
		a.NoError(accepted.err)
		defer fresh.interrupt()
		defer accepted.interrupt()
		a.Equal(newSession, accepted.outcome)
		a.NotEqual(id, accepted.id)
		a.NotEqual(secondID, accepted.id)
		a.Same(l.search.wait, l.owner.listeners.waits[id])
		a.Len(l.owner.listeners.hellos, 1)
		check(one, id, l.search.wait)
		a.Empty(l.owner.listeners.waits)
		a.Empty(l.owner.listeners.hellos)
		checkDrained(t, pool)
	})
}

type blockedConfirm struct {
	carrier
	entered, closed chan struct{}
	writes          int
}

func (w *blockedConfirm) writeFrame(raw []byte) (int, error) {
	w.writes++
	if w.writes == 3 {
		close(w.entered)
		<-w.closed
		return 0, io.ErrClosedPipe
	}
	return w.carrier.writeFrame(raw)
}

func (w *blockedConfirm) Close() error {
	close(w.closed)
	return w.carrier.Close()
}

func TestReconnectPeerBoundCancellation(t *testing.T) {
	for _, what := range []string{"caller", "window", "retire", "retire unrelated New", "unrelated New disabled"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
				defer cancel()
				wait, stopWait := context.WithCancel(ctx)
				defer stopWait()
				dial, listen, id := searchPeers(t, viaBroker, what != "unrelated New disabled")
				listen.start(t, wait, id, false)
				listener := listen.selection.shared
				pool := newAdmission(initialBudgets())
				defer pool.shutdown()
				if what == "unrelated New disabled" {
					left, right := newOnShared(t, ctx, dial, listen, pool, nil)
					a.ErrorIs((<-left).err, ErrOutcome)
					a.Equal(policyRefusal, (<-right).reason)
					a.Same(listen.search.wait, listen.owner.listeners.waits[id])
					listener.retire()
					return
				}
				w := &blockedConfirm{entered: make(chan struct{}), closed: make(chan struct{})}
				var right <-chan reconnectResult
				if what == "retire unrelated New" {
					left, answer := newOnShared(t, ctx, dial, listen, pool, func(c carrier) carrier {
						w.carrier = c
						return w
					})
					defer func() { a.Error((<-left).err) }()
					right = answer
				} else {
					dial.start(t, ctx, id, false)
					x, y := dial.prepare(t, ctx), listen.prepare(t, ctx)
					client, server := pipeCarriers(t)
					w.carrier = server
					left := asyncHandshake(x, client, directPolicy(listen.owner), nil, brokerTransport)
					defer func() { a.Error((<-left).err) }()
					right = asyncHandshake(y, w, directPolicy(dial.owner), pool, brokerTransport)
				}
				<-w.entered
				before := time.Now()
				switch what {
				case "caller":
					stopWait()
				case "window":
					listen.owner.book.mu.Lock()
					listen.owner.listeners.stop(listen.search.wait)
					listen.owner.book.mu.Unlock()
				default:
					listener.retire()
				}
				y := <-right
				a.Error(y.err)
				a.Zero(time.Since(before))
				a.Equal(waitStopped, listen.search.awaitShared())
				a.Empty(listen.owner.pending)
				a.Empty(listen.owner.held)
				state := localState(t, listen.owner)
				a.Len(state.Sessions, 1)
				a.Equal(peerstate.Detached, state.Sessions[peerstate.ID(id)].State)
				checkDrained(t, pool)
			})
		})
	}
}
