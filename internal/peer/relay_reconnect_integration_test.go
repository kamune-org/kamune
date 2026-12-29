//go:build kamune_v3_integration

package peer

import (
	"context"
	"crypto/sha512"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/relaywire"
)

func readyRelay(t testing.TB, r *relayRoute) {
	t.Helper()
	select {
	case <-r.waiting:
	case v := <-r.results:
		t.Fatalf("waiting for relay registration: %v", v.err)
	case <-r.ctx.Done():
		t.Fatal("relay listener stopped")
	case <-time.After(5 * time.Second):
		t.Fatal("waiting for relay listener")
	}
}

func (r *liveRelay) routes(t *testing.T, ctx context.Context, l, d *livePeer) (*relayRoute, *relayRoute) {
	t.Helper()
	a := require.New(t)
	left, err := l.selectRelay(ctx, d.id(), r.target, relayDirections{listen: true}, l.verify(d))
	a.NoError(err)
	t.Cleanup(left.close)
	readyRelay(t, left)
	right, err := d.selectRelay(ctx, l.id(), r.join(), relayDirections{dial: true}, d.verify(l))
	a.NoError(err)
	t.Cleanup(right.close)
	return left, right
}

func relayChat(t *testing.T, ctx context.Context, l, d *relayRoute) (BrokerChat, BrokerChat) {
	t.Helper()
	a := require.New(t)
	x, err := d.newChat(ctx)
	a.NoError(err)
	t.Cleanup(x.Interrupt)
	y := receiveRelay(t, l.results)
	a.NoError(y.err)
	t.Cleanup(y.chat.Interrupt)
	a.True(y.chat.SameSession(x))
	brokerPairMessage(t, x, y.chat)
	brokerPairMessage(t, y.chat, x)
	readyRelay(t, l)
	return y.chat, x
}

func waitRelayLoss(t testing.TB, chats ...BrokerChat) {
	t.Helper()
	a := require.New(t)
	for _, c := range chats {
		select {
		case <-c.r.settled:
		case <-time.After(5 * time.Second):
			t.Fatal("carrier loss did not detach the idle chat")
		}
		cause, err := c.r.dropCause()
		a.NoError(err)
		a.Equal(searchTransport, cause)
	}
}

func relayRun(q *relayReconnect) <-chan relayResult {
	ch := make(chan relayResult, 1)
	go func() {
		c, err := q.run()
		ch <- relayResult{c, err}
	}()
	return ch
}

func relayKeys(t *testing.T, c BrokerChat, fresh bool) [sha512.Size]byte {
	t.Helper()
	a := require.New(t)
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	a.NotEmpty(c.r.exporter)
	if fresh {
		a.Zero(c.r.out.count)
		a.Zero(c.r.in.count)
	}
	return sha512.Sum512(c.r.exporter)
}

func TestRelayPeerReconnect(t *testing.T) {
	r := startLiveRelay(t)
	l, d := r.user(t), r.user(t)
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	first, second := r.pair(t, l, d)
	first.Interrupt()
	second.Interrupt()
	left, right := r.routes(t, ctx, l, d)
	old := <-r.sockets
	x, y := relayChat(t, ctx, left, right)
	a.NotEqual(first.id, x.id)
	u, v := relayChat(t, ctx, left, right)
	a.NotEqual(x.id, u.id)
	prior := relaySession(t, l, x)
	exporter := relayKeys(t, x, false)
	a.NoError(old.Close())
	waitRelayLoss(t, x, y)
	brokerPairMessage(t, u, v)
	ll, err := left.interrupted(ctx, x, true)
	a.NoError(err)
	dd, err := right.interrupted(ctx, y, true)
	a.NoError(err)
	a.Equal(retryBeginPool, ll.next.action)
	a.Equal(retryBeginPool, dd.next.action)
	in := relayRun(ll)
	select {
	case i := <-ll.listening:
		a.Zero(i)
	case failed := <-in:
		t.Fatalf("pool registration failed: %v", failed.err)
	case <-ctx.Done():
		t.Fatal("pool listener not ready")
	}
	dial, err := dd.run()
	a.NoError(err)
	t.Cleanup(dial.Interrupt)
	accepted := receiveRelay(t, in)
	a.NoError(accepted.err)
	listen := accepted.chat
	t.Cleanup(listen.Interrupt)
	a.Equal(retryAttached, ll.next.action)
	a.Equal(retryAttached, dd.next.action)
	a.True(listen.SameSession(dial))
	a.Equal(x.id, listen.id)
	a.Equal(int32(4), l.verified.Load())
	a.Equal(int32(4), d.verified.Load())
	keys := relayKeys(t, listen, true)
	a.True(exporter != keys)
	a.True(keys == relayKeys(t, dial, true))
	fresh := relaySession(t, l, listen)
	a.Greater(fresh.Owner, prior.Owner)
	a.Equal(prior.Generation, fresh.Generation)
	a.True(prior.Pool != fresh.Pool && fresh.Pool == relaySession(t, d, dial).Pool)
	a.Equal(peerstate.Listener, fresh.LastRole)
	_, err = left.interrupted(ctx, x, true)
	a.ErrorIs(err, peerstate.ErrOwner)
	x.Interrupt()
	y.Interrupt()
	brokerPairMessage(t, dial, listen)
	brokerPairMessage(t, listen, dial)
	brokerPairMessage(t, v, u)
	checkDrained(t, l.pool)
}

func reversedRelay(t *testing.T) (*relayReconnect, *relayReconnect, context.CancelFunc) {
	t.Helper()
	a := require.New(t)
	r := startLiveRelay(t)
	lo, hi := r.user(t), r.user(t)
	pos, err := pairOrder(lo.id(), hi.id())
	a.NoError(err)
	if pos == pairHi {
		lo, hi = hi, lo
	}
	// Only the opposite, canonical direction is now enabled.
	x, y := r.pair(t, hi, lo)
	a.NoError(r.initial[0].Close())
	waitRelayLoss(t, x, y)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	left, right := r.routes(t, ctx, lo, hi)
	l, err := left.interrupted(ctx, y, true)
	a.NoError(err)
	d, err := right.interrupted(ctx, x, true)
	a.NoError(err)
	a.NotNil(l.search.wait)
	a.Equal(retryEnterStable, d.next.action)
	return l, d, cancel
}

func TestRelayPeerStable(t *testing.T) {
	a := require.New(t)
	l, d, cancel := reversedRelay(t)
	defer cancel()
	ctx, left, right := l.ctx, l.route, d.route
	in := relayRun(l)
	id := sessionID(l.search.loss.prior.Requested)
	x, y := relayChat(t, ctx, left, right)
	a.NotEqual(id, x.id)
	select {
	case <-in:
		t.Fatal("unrelated chat consumed the stable wait")
	default:
	}
	dial, err := d.run()
	a.NoError(err)
	t.Cleanup(dial.Interrupt)
	listen := receiveRelay(t, left.results)
	a.NoError(listen.err)
	t.Cleanup(listen.chat.Interrupt)
	a.NoError(receiveRelay(t, in).err)
	a.Equal(id, dial.id)
	a.True(listen.chat.SameSession(dial))
	brokerPairMessage(t, dial, listen.chat)
	brokerPairMessage(t, y, x)
	_, err = l.run()
	a.ErrorIs(err, ErrState)
}

func TestRelayPeerCancelFullQueue(t *testing.T) {
	a := require.New(t)
	l, _, cancel := reversedRelay(t)
	pending := l.route.local.peers.pending
	var n int
	for len(pending) < cap(pending) {
		pending <- struct{}{}
		n++
	}
	defer func() {
		for range n {
			<-pending
		}
	}()
	cancel()
	_, err := l.run()
	a.Error(err)
	a.NotErrorIs(err, ErrAdmission)
	a.Equal(waitStopped, l.search.awaitShared())
}

// Lose just the Confirm at the peer framing boundary. The physical
// relay legs, registration, peer proofs and local commits are real.
func loseRelayConfirm(t *testing.T, ctx context.Context, d *relayReconnect, left *relayRoute) BrokerChat {
	t.Helper()
	a := require.New(t)
	r := d.route
	x, end, _, err := d.search.prepare(ctx, d.next.ticket, r.choice)
	a.NoError(err)
	a.NotNil(x)
	wire, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	w, err := r.open(wire, x)
	a.NoError(err)
	t.Cleanup(func() { _ = w.Close() })
	q := brokerPeerOrder{x: x, peers: r.local.peers, expected: x.pin.Identity, verify: r.verify}
	published := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, next, err := x.reconnectPeer(reconnectPath{
			wire: &lostReconnectConfirm{carrier: w, published: published},
			at:   w.Registered(), from: relayJoin, verify: w.verify(q.compare),
		})
		d.next = next
		done <- err
	}()
	accepted := receiveRelay(t, left.results)
	close(published)
	a.NoError(accepted.err)
	t.Cleanup(accepted.chat.Interrupt)
	a.ErrorIs(<-done, io.ErrUnexpectedEOF)
	a.Equal(retrySameRoute, d.next.action)
	waitRelayLoss(t, accepted.chat)
	readyRelay(t, left)
	return accepted.chat
}

func registerPoolSlot(t *testing.T, ctx context.Context, left *relayRoute, root peerstate.Root, i byte) relayCarrier {
	t.Helper()
	a := require.New(t)
	pool := relayPool{root: root}
	defer pool.discard()
	setup, err := left.create.Begin(ctx, relaywire.Create)
	a.NoError(err)
	c, err := left.local.connect(ctx, setup, func(context.Context, [32]byte) (relaywire.Token, error) {
		token, err := pool.token(relayService{deployment: left.choice.deployment}, i)
		defer token.discard()
		return relaywire.Token{Value: token.value}, err
	})
	a.NoError(err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// Hold actual authenticated stale registrations. No clock adjustment,
// private hub access or shortcuts through the retry state machine.
func occupyRelayPool(t *testing.T, ctx context.Context, left *relayRoute, root peerstate.Root) {
	t.Helper()
	for i := range byte(poolTokens) {
		registerPoolSlot(t, ctx, left, root, i)
	}
}

func TestRelayPeerLostConfirm(t *testing.T) {
	for _, when := range []string{"during pool", "after exhaustion"} {
		t.Run(when, func(t *testing.T) {
			a := require.New(t)
			l, d, cancel := reversedRelay(t)
			defer cancel()
			ctx, left := l.ctx, l.route
			limit := d.search.clock.phaseEnd
			id := d.search.loss.prior.Requested
			owner := d.route.local.peers.owner
			before := *localState(t, owner).Sessions[id]
			lost := loseRelayConfirm(t, ctx, d, left)
			a.NoError(receiveRelay(t, relayRun(l)).err)
			a.True(before == *localState(t, owner).Sessions[id])
			other := left.local.peers.owner
			current := *localState(t, other).Sessions[id]
			a.Equal(peerstate.Listener, before.LastRole)
			a.Equal(peerstate.Listener, current.LastRole)
			a.True(current.Pool != before.Pool)
			next, err := left.interrupted(ctx, lost, false)
			a.NoError(err)
			a.Equal(retryBeginPool, next.next.action)
			a.True(next.search.loss.prior.DenyFallback)
			if when == "during pool" {
				ch := relayRun(next)
				select {
				case index := <-next.listening:
					a.Zero(index)
				case v := <-ch:
					t.Fatalf("pool listener failed: %v", v.err)
				case <-ctx.Done():
					t.Fatal("pool listener not ready")
				}
				// A timely standing hello still needs a matching wait.
				_, err = d.run()
				a.ErrorIs(err, ErrOutcome)
				a.Equal(retryStop, d.next.action)
				a.ErrorIs(receiveRelay(t, left.results).err, ErrOutcome)
				cancel()
				a.Error(receiveRelay(t, ch).err)
				a.True(current == *localState(t, other).Sessions[id])
				return
			}
			occupyRelayPool(t, ctx, left, current.Pool)
			ch := relayRun(next)
			a.Eventually(func() bool {
				other.book.mu.Lock()
				defer other.book.mu.Unlock()
				return next.search.wait != nil
			}, 5*time.Second, time.Millisecond)
			dial, err := d.run()
			a.NoError(err)
			t.Cleanup(dial.Interrupt)
			listen := receiveRelay(t, left.results)
			a.NoError(listen.err)
			t.Cleanup(listen.chat.Interrupt)
			a.NoError(receiveRelay(t, ch).err)
			a.Equal(limit, d.search.clock.phaseEnd)
			a.True(dial.SameSession(listen.chat))
			a.Equal(sessionID(id), dial.id)
			fresh := localState(t, owner).Sessions[id].Pool
			a.True(fresh != current.Pool && fresh != before.Pool)
			a.True(fresh == localState(t, other).Sessions[id].Pool)
			brokerPairMessage(t, dial, listen.chat)
		})
	}
}

func TestRelayPeerExclusiveStable(t *testing.T) {
	a := require.New(t)
	r := startLiveRelay(t)
	lo, hi := r.user(t), r.user(t)
	pos, err := pairOrder(lo.id(), hi.id())
	a.NoError(err)
	if pos == pairHi {
		lo, hi = hi, lo
	}
	x, y := r.pair(t, hi, lo)
	a.NoError(r.initial[0].Close())
	waitRelayLoss(t, x, y)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	left, err := lo.chooseRelay(ctx, hi.id(), r.target,
		relayDirections{listen: true}, lo.verify(hi), false)
	a.NoError(err)
	defer left.close()
	right, err := hi.chooseRelay(ctx, lo.id(), r.join(),
		relayDirections{dial: true}, hi.verify(lo), false)
	a.NoError(err)
	defer right.close()
	l, err := left.interrupted(ctx, y, true)
	a.NoError(err)
	d, err := right.interrupted(ctx, x, true)
	a.NoError(err)
	a.NotNil(l.search.wait)
	until := l.search.wait.end
	in := relayRun(l)
	readyRelay(t, left)
	_, err = right.newChat(ctx)
	// Either the protected refusal or a close can reach the dialer.
	a.Error(err)
	select {
	case <-left.waiting:
	case result := <-in:
		t.Fatalf("unrelated New spent the wait: %v", result.err)
	case <-ctx.Done():
		t.Fatal("listener did not register again")
	}
	a.Equal(until, l.search.wait.end)
	dial, err := d.run()
	a.NoError(err)
	defer dial.Interrupt()
	listen := receiveRelay(t, in)
	a.NoError(listen.err)
	defer listen.chat.Interrupt()
	left.close()
	right.close()
	a.True(listen.chat.SameSession(dial))
	a.Equal(x.id, dial.id)
	brokerPairMessage(t, dial, listen.chat)
}
