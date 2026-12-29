//go:build kamune_v3_integration

package broker

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

type chatLocal struct {
	redacted
	peers peer.V3BrokerPeers
	store engine.V3Owner
	id    attest.PublicIdentity
}

func chatOwner(t testing.TB, store engine.V3Owner) chatLocal {
	t.Helper()
	a := require.New(t)
	peers, err := peer.V3TestOpenBrokerPeers(t.Context(), store)
	a.NoError(err)
	return chatWith(t, store, peers)
}

func chatWith(t testing.TB, store engine.V3Owner, peers peer.V3BrokerPeers) chatLocal {
	t.Helper()
	a := require.New(t)
	t.Cleanup(func() { a.NoError(peers.Close()) })
	return chatLocal{peers: peers, store: store, id: store.Key.Identity()}
}

func chatMemory(t testing.TB) chatLocal {
	t.Helper()
	return chatOwner(t, newChatStore(t))
}

func newChatStore(t testing.TB) engine.V3Owner {
	t.Helper()
	a := require.New(t)
	store, err := engine.V3TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(store.Close()) })
	return store
}

func (p chatLocal) pin(t testing.TB) attest.PublicIdentity {
	t.Helper()
	r, err := p.store.Pins.Snapshot(t.Context())
	require.New(t).NoError(err)
	return r.Identity
}

func (p chatLocal) state(t testing.TB) *peerstate.Ledger {
	t.Helper()
	var state *peerstate.Ledger
	err := p.store.Ledger.Read(nil, func(l *peerstate.Ledger) error {
		state = l.Clone()
		return nil
	})
	require.New(t).NoError(err)
	t.Cleanup(state.Discard)
	return state
}

type chatCheck struct {
	redacted
	want   peer.V3BrokerComparison
	calls  atomic.Int32
	prompt func(context.Context) error
}

func (v *chatCheck) verify(ctx context.Context, c peer.V3BrokerComparison) error {
	if v.calls.Add(1) != 1 || c != v.want {
		return peer.ErrVerification
	}
	if v.prompt != nil {
		return v.prompt(ctx)
	}
	return ctx.Err()
}

type chatPair struct {
	redacted
	l                inviting
	paths            *pinPaths
	listen, dial     chatLocal
	issuer, redeemer *pinChat
	left, right      *chatCheck
}

func newChatPair(t testing.TB, l inviting, listen, dial chatLocal) *chatPair {
	t.Helper()
	c := &chatPair{l: l, paths: l.paths(t), listen: listen, dial: dial}
	c.left = &chatCheck{want: peer.V3BrokerComparison{
		Contact: [16]byte{1},
		Local:   listen.id, Candidate: dial.id, Role: peer.V3BrokerListen, Pinned: listen.pin(t) == dial.id,
	}}
	c.right = &chatCheck{want: peer.V3BrokerComparison{
		Contact: [16]byte{1},
		Local:   dial.id, Candidate: listen.id, Role: peer.V3BrokerDial, Pinned: dial.pin(t) == listen.id,
	}}
	return c
}

func (c *chatPair) offer(t testing.TB, ctx context.Context, expected attest.PublicIdentity, until time.Time) (string, uint64) {
	t.Helper()
	a := require.New(t)
	l := c.l
	k, err := l.issueChat(ctx, c.listen.peers, uint64(until.Unix()), expected, c.left.verify)
	a.NoError(err)
	c.issuer = k
	t.Cleanup(k.cancel)
	a.NoError(l.await(ctx, k.h, true))
	link, expiry, err := k.share()
	a.NoError(err)
	a.NotEmpty(link)
	return link, expiry
}

func (c *chatPair) join(t testing.TB, ctx context.Context, addr netip.AddrPort, link string, expected attest.PublicIdentity) {
	t.Helper()
	a := require.New(t)
	l := c.l
	goal := pinTarget(t, l.service.local, engine.V3Dial)
	d := pinEndpoint(t, testSocket(t, l.n, addr), l.service.local, goal.Role)
	k, err := d.redeemChat(ctx, c.dial.peers, goal, l.service.signer.Identity(), expected, link, c.right.verify)
	a.NoError(err)
	c.redeemer = k
	t.Cleanup(k.p.close)
	t.Cleanup(k.cancel)
	a.NoError(k.p.await(ctx, k.h, false))
	a.NoError(l.await(ctx, c.issuer.h, false))
}

type chatResult struct {
	redacted
	chat peer.V3BrokerChat
	err  error
}

func (c *chatPair) start() <-chan chatResult {
	result := make(chan chatResult, 1)
	go func() {
		left, err := c.issuer.accept(c.paths)
		result <- chatResult{chat: left, err: err}
	}()
	return result
}

func (c *chatPair) exchange(t testing.TB, ctx context.Context) (chatResult, chatResult) {
	t.Helper()
	done := c.start()
	chat, err := c.redeemer.dial()
	t.Cleanup(chat.Interrupt)
	select {
	case result := <-done:
		t.Cleanup(result.chat.Interrupt)
		return result, chatResult{chat: chat, err: err}
	case <-ctx.Done():
		t.Fatal("peer exchange failed to return")
		return chatResult{}, chatResult{}
	}
}

func chatTraffic(t testing.TB, ctx context.Context, left, right peer.V3BrokerChat) {
	t.Helper()
	a := require.New(t)
	a.True(left.SameSession(right))
	for i := range 2 {
		message := []byte{1, 2, 3, byte(i)}
		a.NoError(left.Send(message))
		type received struct {
			data []byte
			err  error
		}
		done := make(chan received, 1)
		go func(receiver peer.V3BrokerChat) {
			data, err := receiver.Receive()
			done <- received{data, err}
		}(right)
		select {
		case got := <-done:
			a.NoError(got.err)
			a.Equal(message, got.data)
		case <-ctx.Done():
			t.Fatal("no protected peer record")
		}
		left, right = right, left
	}
}

func TestPinnedChatExchange(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	l := runningListener(t)
	listen, dial := chatOwner(t, l.local), chatMemory(t)
	c := newChatPair(t, l, listen, dial)
	link, _ := c.offer(t, ctx, dial.id, time.Now().Add(5*time.Minute))
	c.join(t, ctx, otherAddr, link, listen.id)
	issuer, redeemer := c.issuer, c.redeemer
	a.NotZero(issuer.h.peerOrder)
	a.NotZero(redeemer.h.peerOrder)
	a.False(issuer.h.peerOrder == redeemer.h.peerOrder)
	_, err := l.owner.take(ctx, issuer.h)
	a.ErrorIs(err, errAssociation)
	_, err = c.paths.admit(ctx, l.pinned, issuer.h)
	a.ErrorIs(err, errAssociation)
	_, err = redeemer.p.dialPath(ctx, redeemer.h)
	a.ErrorIs(err, errAssociation)
	_, err = issuer.dial()
	a.ErrorIs(err, errAssociation)
	_, err = redeemer.accept(c.paths)
	a.ErrorIs(err, errAssociation)
	_, err = l.launchFor(ctx, issuer.h, roleListen, redeemer.h.peerOrder)
	a.ErrorIs(err, errAssociation)
	a.Zero(c.left.calls.Load())
	a.Zero(c.right.calls.Load())
	a.Zero(listen.pin(t))
	a.Zero(dial.pin(t))
	left, right := c.exchange(t, ctx)
	a.NoError(left.err)
	a.NoError(right.err)
	a.Equal(int32(1), c.left.calls.Load())
	a.Equal(int32(1), c.right.calls.Load())
	a.Equal(dial.id, listen.pin(t))
	a.Equal(listen.id, dial.pin(t))
	chatTraffic(t, ctx, left.chat, right.chat)
	_, err = issuer.accept(c.paths)
	a.ErrorIs(err, errAssociation)
	_, err = redeemer.dial()
	a.ErrorIs(err, errAssociation)
	issuer.cancel()
	redeemer.cancel()
	l.replaceGrant(t, listen.store.Brokers, engine.V3Listen)
	<-l.done
	redeemer.p.close()
	a.NoError(c.paths.close(ctx))
	chatTraffic(t, ctx, left.chat, right.chat)
	for _, p := range []chatLocal{listen, dial} {
		state := p.state(t)
		a.Len(state.Sessions, 1)
		for _, session := range state.Sessions {
			a.Equal(peerstate.Active, session.State)
			a.Zero(session.Generation)
			a.Zero(session.Pool)
		}
	}
	left.chat.Interrupt()
	right.chat.Interrupt()
	for _, p := range []chatLocal{listen, dial} {
		for _, session := range p.state(t).Sessions {
			a.Equal(peerstate.Detached, session.State)
		}
	}
}

// Include the listener's issuance, the dialer's service setup, both
// registrations, match, path and peer handshake through attachment.
// Each sample starts from unpaired owners with empty peer pins.
func BenchmarkPinnedChat(b *testing.B) {
	a := require.New(b)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		c := chatFixture(b)
		ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
		b.StartTimer()
		text, _ := c.offer(b, ctx, c.dial.id, time.Now().Add(time.Minute))
		c.join(b, ctx, otherAddr, text, c.listen.id)
		x, y := c.exchange(b, ctx)
		b.StopTimer()
		a.NoError(x.err)
		a.NoError(y.err)
		a.True(x.chat.SameSession(y.chat))
		x.chat.Interrupt()
		y.chat.Interrupt()
		c.redeemer.p.close()
		a.NoError(c.paths.close(ctx))
		c.l.service.shutdown()
		cancel()
		for _, p := range []chatLocal{c.listen, c.dial} {
			a.NoError(p.peers.Close())
			a.NoError(p.store.Close())
		}
		b.StartTimer()
	}
}
