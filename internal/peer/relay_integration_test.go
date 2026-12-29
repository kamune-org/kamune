//go:build kamune_v3_integration

package peer

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// Keep the server ends so a test can drop one physical carrier
// without telling either peer why its connection disappeared.
type liveRelay struct {
	id      attest.PublicIdentity
	client  relayconn.V3TestClient
	target  engine.V3TestRelayTarget
	sockets chan net.Conn
	initial [2]net.Conn
}

func startLiveRelay(t testing.TB) *liveRelay {
	t.Helper()
	a := require.New(t)
	d, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{41}, 32), bytes.Repeat([]byte{42}, 32))
	a.NoError(err)
	t.Cleanup(d.Close)
	h, err := relayhub.New(relayhub.Limits{Sessions: 32, Queue: 16, TTLSecs: 60, SessionSecs: 300})
	a.NoError(err)
	access := relayleg.V3TestPublic()
	t.Cleanup(access.Close)
	service, err := relayconn.V3TestNewService(h, access, d.Relay(), 16, admit.Rate{PerSecond: 64, Burst: 64})
	a.NoError(err)
	ctx, stop := context.WithCancel(t.Context())
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp4", "127.0.0.1:0")
	a.NoError(err)
	addr, err := serviceaddr.Parse("tcp://"+ln.Addr().String(), serviceaddr.Relay, serviceaddr.Manual)
	a.NoError(err)
	r := &liveRelay{id: d.Identity(), client: relayconn.V3TestClient{Access: access},
		target: engine.V3TestRelayTarget{Installation: servicepin.Installation{1}, Address: addr, Mode: relaywire.Create}, sockets: make(chan net.Conn, 128)}
	var group sync.WaitGroup
	group.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case r.sockets <- c:
			case <-ctx.Done():
				_ = c.Close()
				return
			}
			group.Go(func() { _ = service.Serve(ctx, c) })
		}
	})
	t.Cleanup(func() { stop(); _ = ln.Close(); h.Close(); group.Wait() })
	return r
}

type livePeer struct {
	*relayPeers
	store    engine.V3TestOwner
	verified atomic.Int32
}

func (r *liveRelay) open(t testing.TB, store engine.V3TestOwner) *livePeer {
	t.Helper()
	a := require.New(t)
	b, err := openRelayPeers(t.Context(), store, r.client)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(b.close()) })
	return &livePeer{relayPeers: b, store: store}
}

func (r *liveRelay) user(t testing.TB) *livePeer {
	t.Helper()
	o, err := engine.V3TestMemory()
	a := require.New(t)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	return r.open(t, o)
}

func (p *livePeer) id() attest.PublicIdentity { return p.store.Key.Identity() }

func (p *livePeer) verify(other *livePeer) V3TestBrokerVerifier {
	return func(ctx context.Context, c V3TestBrokerComparison) error {
		if c.Local != p.id() || c.Candidate != other.id() {
			return ErrVerification
		}
		p.verified.Add(1)
		return ctx.Err()
	}
}

func (r *liveRelay) join() engine.V3TestRelayTarget {
	t := r.target
	t.Mode = relaywire.Join
	return t
}

func receiveRelay(t testing.TB, ch <-chan relayResult) relayResult {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(8 * time.Second):
		t.Fatal("relay operation timed out")
	}
	return relayResult{}
}

func (r *liveRelay) pair(t *testing.T, l, d *livePeer) (V3TestBrokerChat, V3TestBrokerChat) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	a := require.New(t)
	link, in, err := l.invite(ctx, r.target, r.id, attest.PublicIdentity{}, uint64(time.Now().Unix())+120, l.verify(d), nil)
	a.NoError(err)
	right, err := d.redeem(ctx, r.join(), r.id, attest.PublicIdentity{}, link, d.verify(l))
	a.NoError(err)
	left := receiveRelay(t, in)
	a.NoError(left.err)
	a.True(left.chat.SameSession(right))
	t.Cleanup(left.chat.Interrupt)
	t.Cleanup(right.Interrupt)
	brokerPairMessage(t, left.chat, right)
	a.Zero(localState(t, l.peers.owner).Peers[d.id()].Generation)
	x, y := mutualBrokerPair(t, left.chat, right)
	a.NoError(left.chat.CommitPair(x))
	a.NoError(right.CommitPair(y))
	a.Equal(int32(1), l.verified.Load())
	a.Equal(int32(1), d.verified.Load())
	brokerPairMessage(t, right, left.chat)
	r.initial = [2]net.Conn{<-r.sockets, <-r.sockets}
	return left.chat, right
}

func relaySession(t *testing.T, p *livePeer, c V3TestBrokerChat) peerstate.Entry {
	t.Helper()
	a := require.New(t)
	s := localState(t, p.peers.owner).Sessions[peerstate.ID(c.id)]
	a.NotNil(s)
	a.NotZero(s.Generation)
	a.True(s.Pool != (peerstate.Root{}))
	return *s
}

func TestRelayPeerInvite(t *testing.T) {
	r := startLiveRelay(t)
	l, d := r.user(t), r.user(t)
	x, y := r.pair(t, l, d)
	ls, ds := relaySession(t, l, x), relaySession(t, d, y)
	a := require.New(t)
	a.True(ls.Pool == ds.Pool)
	a.Equal(ls.Generation, ds.Generation)
	checkDrained(t, l.pool)
}

func TestRelayPeerReject(t *testing.T) {
	r := startLiveRelay(t)
	l, d := r.user(t), r.user(t)
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	link, in, err := l.invite(ctx, r.target, r.id, d.id(), uint64(time.Now().Unix())+60, l.verify(d), nil)
	a.NoError(err)
	_, err = d.redeem(ctx, r.join(), r.id, r.id, link, d.verify(l))
	a.ErrorIs(err, engine.ErrV3ServiceTrust)
	a.Empty(d.peers.pending)
	a.Zero(d.verified.Load())
	deny := func(context.Context, V3TestBrokerComparison) error { return ErrVerification }
	_, err = d.redeem(ctx, r.join(), r.id, l.id(), link, deny)
	a.ErrorIs(err, ErrVerification)
	a.Error(receiveRelay(t, in).err)
	a.Zero(l.verified.Load())
	_, err = d.redeem(ctx, r.join(), r.id, l.id(), link, d.verify(l))
	var refused *relayconn.V3TestRefusalError
	a.ErrorAs(err, &refused)
	a.Equal(relaywire.NotFound, refused.Reason)
	a.Empty(localState(t, d.peers.owner).Sessions)
	a.Empty(localState(t, l.peers.owner).Sessions)
	checkDrained(t, l.pool)
}

func TestRelayPeerWithdraw(t *testing.T) {
	r := startLiveRelay(t)
	l, d := r.user(t), r.user(t)
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, in, err := l.invite(ctx, r.target, r.id, d.id(), uint64(time.Now().Unix())+60, l.verify(d), nil)
	a.NoError(err)
	a.NoError(l.close())
	a.Error(receiveRelay(t, in).err)
	a.Empty(l.peers.pending)
	checkDrained(t, l.pool)
}

// Even a second authenticated address of the very same installation
// cannot redirect an automatic retry or consume the original loss.
func TestRelayPeerOriginalEndpoint(t *testing.T) {
	a := require.New(t)
	r, other := startLiveRelay(t), startLiveRelay(t)
	l, d := r.user(t), r.user(t)
	x, y := r.pair(t, l, d)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	a.Equal(r.id, other.id)
	setup, err := l.services.Begin(ctx, other.target, other.id)
	a.NoError(err)
	leg, err := l.connect(ctx, setup, func(context.Context, [32]byte) (relaywire.Token, error) {
		return relaywire.Token{Value: [32]byte{5}}, nil
	})
	a.NoError(err)
	a.NoError(leg.Close())
	alt, err := l.selectRelay(ctx, d.id(), other.target, relayDirections{dial: true}, l.verify(d))
	a.NoError(err)
	defer alt.close()
	a.NoError(r.initial[0].Close())
	waitRelayLoss(t, x, y)
	_, err = alt.interrupted(ctx, x, true)
	a.ErrorIs(err, ErrRouting)
	left, _ := r.routes(t, ctx, l, d)
	q, err := left.interrupted(ctx, x, true)
	a.NoError(err)
	a.Equal(retryBeginPool, q.next.action)
	cancel()
	_, err = q.run()
	a.Error(err)
}

func TestRelayPeerRenewWhileVerifying(t *testing.T) {
	a := require.New(t)
	r := startLiveRelay(t)
	l, d := r.user(t), r.user(t)
	r.pair(t, l, d)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var first atomic.Bool
	blocked := make(chan struct{})
	check := func(ctx context.Context, c V3TestBrokerComparison) error {
		if first.CompareAndSwap(false, true) {
			close(blocked)
			<-ctx.Done()
			return ctx.Err()
		}
		return l.verify(d)(ctx, c)
	}
	left, err := l.selectRelay(ctx, d.id(), r.target, relayDirections{listen: true}, check)
	a.NoError(err)
	defer left.close()
	readyRelay(t, left)
	right, err := d.selectRelay(ctx, l.id(), r.join(), relayDirections{dial: true}, d.verify(l))
	a.NoError(err)
	defer right.close()
	stalled, stop := context.WithCancel(ctx)
	defer stop()
	result := make(chan relayResult, 1)
	go func() {
		c, err := right.newChat(stalled)
		result <- relayResult{c, err}
	}()
	select {
	case <-blocked:
	case <-ctx.Done():
		t.Fatal("verifier did not start")
	}
	readyRelay(t, left)
	x, y := relayChat(t, ctx, left, right)
	stop()
	a.Error(receiveRelay(t, result).err)
	a.ErrorIs(receiveRelay(t, left.results).err, context.Canceled)
	a.Len(localState(t, l.peers.owner).Sessions, 2)
	brokerPairMessage(t, x, y)
	checkDrained(t, l.pool)
}
