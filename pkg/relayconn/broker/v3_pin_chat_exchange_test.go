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

type chatLocalV3 struct {
	v3Redacted
	peers peer.V3TestBrokerPeers
	store engine.V3TestOwner
	id    attest.PublicIdentity
}

func chatOwnerV3(t testing.TB, store engine.V3TestOwner) chatLocalV3 {
	t.Helper()
	a := require.New(t)
	peers, err := peer.V3TestOpenBrokerPeers(t.Context(), store)
	a.NoError(err)
	return chatWithV3(t, store, peers)
}

func chatWithV3(t testing.TB, store engine.V3TestOwner, peers peer.V3TestBrokerPeers) chatLocalV3 {
	t.Helper()
	a := require.New(t)
	t.Cleanup(func() { a.NoError(peers.Close()) })
	return chatLocalV3{peers: peers, store: store, id: store.Key.Identity()}
}

func chatMemoryV3(t testing.TB) chatLocalV3 {
	t.Helper()
	return chatOwnerV3(t, newChatStoreV3(t))
}

func newChatStoreV3(t testing.TB) engine.V3TestOwner {
	t.Helper()
	a := require.New(t)
	store, err := engine.V3TestMemory()
	a.NoError(err)
	t.Cleanup(func() { a.NoError(store.Close()) })
	return store
}

func (p chatLocalV3) pin(t testing.TB) attest.PublicIdentity {
	t.Helper()
	r, err := p.store.Pins.Snapshot(t.Context())
	require.New(t).NoError(err)
	return r.Identity
}

func (p chatLocalV3) state(t testing.TB) *peerstate.Ledger {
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

type chatCheckV3 struct {
	v3Redacted
	want   peer.V3TestBrokerComparison
	calls  atomic.Int32
	prompt func(context.Context) error
}

func (v *chatCheckV3) verify(ctx context.Context, c peer.V3TestBrokerComparison) error {
	if v.calls.Add(1) != 1 || c != v.want {
		return peer.ErrVerification
	}
	if v.prompt != nil {
		return v.prompt(ctx)
	}
	return ctx.Err()
}

type chatPairV3 struct {
	v3Redacted
	l                invitingV3
	paths            *pinPathsV3
	listen, dial     chatLocalV3
	issuer, redeemer *pinChatV3
	left, right      *chatCheckV3
}

func newChatPairV3(t testing.TB, l invitingV3, listen, dial chatLocalV3) *chatPairV3 {
	t.Helper()
	c := &chatPairV3{l: l, paths: l.paths(t), listen: listen, dial: dial}
	c.left = &chatCheckV3{want: peer.V3TestBrokerComparison{
		Contact: [16]byte{1},
		Local:   listen.id, Candidate: dial.id, Role: peer.V3TestBrokerListen, Pinned: listen.pin(t) == dial.id,
	}}
	c.right = &chatCheckV3{want: peer.V3TestBrokerComparison{
		Contact: [16]byte{1},
		Local:   dial.id, Candidate: listen.id, Role: peer.V3TestBrokerDial, Pinned: dial.pin(t) == listen.id,
	}}
	return c
}

func (c *chatPairV3) offer(t testing.TB, ctx context.Context, expected attest.PublicIdentity, until time.Time) (string, uint64) {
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

func (c *chatPairV3) join(t testing.TB, ctx context.Context, addr netip.AddrPort, link string, expected attest.PublicIdentity) {
	t.Helper()
	a := require.New(t)
	l := c.l
	goal := pinTargetV3(t, l.service.local, engine.V3TestDial)
	d := pinEndpointV3(t, socketV3(t, l.n, addr), l.service.local, goal.Role)
	k, err := d.redeemChat(ctx, c.dial.peers, goal, l.service.signer.Identity(), expected, link, c.right.verify)
	a.NoError(err)
	c.redeemer = k
	t.Cleanup(k.p.close)
	t.Cleanup(k.cancel)
	a.NoError(k.p.await(ctx, k.h, false))
	a.NoError(l.await(ctx, c.issuer.h, false))
}

type chatResultV3 struct {
	v3Redacted
	chat peer.V3TestBrokerChat
	err  error
}

func (c *chatPairV3) start() <-chan chatResultV3 {
	result := make(chan chatResultV3, 1)
	go func() {
		left, err := c.issuer.accept(c.paths)
		result <- chatResultV3{chat: left, err: err}
	}()
	return result
}

func (c *chatPairV3) exchange(t testing.TB, ctx context.Context) (chatResultV3, chatResultV3) {
	t.Helper()
	done := c.start()
	chat, err := c.redeemer.dial()
	t.Cleanup(chat.Interrupt)
	select {
	case result := <-done:
		t.Cleanup(result.chat.Interrupt)
		return result, chatResultV3{chat: chat, err: err}
	case <-ctx.Done():
		t.Fatal("peer exchange failed to return")
		return chatResultV3{}, chatResultV3{}
	}
}

func chatTrafficV3(t testing.TB, ctx context.Context, left, right peer.V3TestBrokerChat) {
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
		go func(receiver peer.V3TestBrokerChat) {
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

func TestV3PinnedChatExchange(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	l := runningListenerV3(t)
	listen, dial := chatOwnerV3(t, l.local), chatMemoryV3(t)
	c := newChatPairV3(t, l, listen, dial)
	link, _ := c.offer(t, ctx, dial.id, time.Now().Add(5*time.Minute))
	c.join(t, ctx, otherAddrV3, link, listen.id)
	issuer, redeemer := c.issuer, c.redeemer
	a.NotZero(issuer.h.peerOrder)
	a.NotZero(redeemer.h.peerOrder)
	a.False(issuer.h.peerOrder == redeemer.h.peerOrder)
	_, err := l.owner.take(ctx, issuer.h)
	a.ErrorIs(err, errV3Association)
	_, err = c.paths.admit(ctx, l.pinnedV3, issuer.h)
	a.ErrorIs(err, errV3Association)
	_, err = redeemer.p.dialPath(ctx, redeemer.h)
	a.ErrorIs(err, errV3Association)
	_, err = issuer.dial()
	a.ErrorIs(err, errV3Association)
	_, err = redeemer.accept(c.paths)
	a.ErrorIs(err, errV3Association)
	_, err = l.launchFor(ctx, issuer.h, v3Listen, redeemer.h.peerOrder)
	a.ErrorIs(err, errV3Association)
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
	chatTrafficV3(t, ctx, left.chat, right.chat)
	_, err = issuer.accept(c.paths)
	a.ErrorIs(err, errV3Association)
	_, err = redeemer.dial()
	a.ErrorIs(err, errV3Association)
	issuer.cancel()
	redeemer.cancel()
	l.replaceGrant(t, listen.store.Brokers, engine.V3TestListen)
	<-l.done
	redeemer.p.close()
	a.NoError(c.paths.close(ctx))
	chatTrafficV3(t, ctx, left.chat, right.chat)
	for _, p := range []chatLocalV3{listen, dial} {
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
	for _, p := range []chatLocalV3{listen, dial} {
		for _, session := range p.state(t).Sessions {
			a.Equal(peerstate.Detached, session.State)
		}
	}
}

// Include the listener's issuance, the dialer's service setup, both
// registrations, match, path and peer handshake through attachment.
// Each sample starts from unpaired owners with empty peer pins.
func BenchmarkV3PinnedChat(b *testing.B) {
	a := require.New(b)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		c := chatFixtureV3(b)
		ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
		b.StartTimer()
		text, _ := c.offer(b, ctx, c.dial.id, time.Now().Add(time.Minute))
		c.join(b, ctx, otherAddrV3, text, c.listen.id)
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
		for _, p := range []chatLocalV3{c.listen, c.dial} {
			a.NoError(p.peers.Close())
			a.NoError(p.store.Close())
		}
		b.StartTimer()
	}
}
