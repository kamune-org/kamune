//go:build kamune_v3_integration

package peer

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// Two distinct endpoint associations and independent local access
// configurations, backed by one verified deployment and switch.
func privateWebSockets(t testing.TB) (*liveRelay, *liveRelay) {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithCancel(t.Context())
	key := func() relayleg.ServiceAccess {
		k, err := relayleg.PrivateAccess("psk2-" + strings.Repeat("c", 51) + "a")
		a.NoError(err)
		t.Cleanup(k.Close)
		return k
	}
	d, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{21}, 32), bytes.Repeat([]byte{22}, 32))
	a.NoError(err)
	t.Cleanup(d.Close)
	h, err := relayhub.New(relayhub.Limits{Sessions: 16, Queue: 16, TTLSecs: 60, SessionSecs: 300})
	a.NoError(err)
	t.Cleanup(h.Close)
	service, err := relayconn.TestNewService(h, key(), d.Relay(), 16, admit.Rate{PerSecond: 1024, Burst: 1024})
	a.NoError(err)
	endpoint := func(secure bool) *liveRelay {
		r := &liveRelay{id: d.Identity(), client: relayconn.Client{Access: key()}, sockets: make(chan net.Conn, 64)}
		// httptest.Close does not join hijacked WebSocket handlers.
		var handlers sync.WaitGroup
		t.Cleanup(handlers.Wait)
		ws := service.WebSocket(ctx)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			handlers.Add(1)
			defer handlers.Done()
			ws.ServeHTTP(w, req)
		}))
		if secure {
			server.Config.ConnState = func(c net.Conn, state http.ConnState) {
				if state == http.StateNew {
					r.sockets <- c
				}
			}
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			server.StartTLS()
			r.client.Certificate = server.Certificate()
		} else {
			server.Start()
		}
		t.Cleanup(server.Close)
		address, err := serviceaddr.Parse("ws"+strings.TrimPrefix(server.URL, "http")+"/ws", serviceaddr.Relay, serviceaddr.Manual)
		a.NoError(err)
		digest, err := r.id.DeploymentFingerprint()
		a.NoError(err)
		r.client.AccessEndpoint, err = address.Shared(digest)
		a.NoError(err)
		r.target = engine.RelayTarget{Address: address, Installation: servicepin.Installation{1}, Mode: relaywire.Create}
		return r
	}
	secure, plain := endpoint(true), endpoint(false)
	t.Cleanup(cancel)
	return secure, plain
}

func (p *livePeer) pinned(other *livePeer) BrokerVerifier {
	return func(ctx context.Context, c BrokerComparison) error {
		if !c.Pinned {
			return ErrVerification
		}
		return p.verify(other)(ctx, c)
	}
}

func advertiseWS(t testing.TB, p *livePeer, ws *liveRelay, expiry uint64) engine.RelayOrigin {
	t.Helper()
	a := require.New(t)
	setup, err := p.services.Issue(t.Context(), ws.target, ws.id, expiry)
	a.NoError(err)
	tmp, _, err := ws.client.Connect(setup, nil)
	a.NoError(err)
	a.NoError(tmp.Close())
	return setup.Origin()
}

// RFC006 §9. Registration stays on pinned WSS. The invitation carries
// exactly the verified WS endpoint selected for the other peer.
func TestRelayPeerMixedWebSockets(t *testing.T) {
	a := require.New(t)
	wss, ws := privateWebSockets(t)
	l, d := wss.user(t), ws.user(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	offer := uint64(time.Now().Unix()) + 120
	// Associate the second endpoint explicitly on the inviter's owner.
	dest := advertiseWS(t, l, ws, offer)
	_, err := d.services.IssueAt(ctx, wss.target, wss.id, offer, &dest)
	a.ErrorIs(err, engine.ErrServiceTrust)
	foreign := wss.target
	foreign.Installation[0]++
	_, err = l.services.IssueAt(ctx, foreign, wss.id, offer, &dest)
	a.ErrorIs(err, engine.ErrServiceTrust)
	link, waiting, err := l.invite(ctx, wss.target, wss.id, d.id(), offer, l.verify(d), &dest)
	a.NoError(err)
	first := <-wss.sockets
	_, err = d.redeem(ctx, wss.join(), wss.id, l.id(), link, d.verify(l))
	a.ErrorIs(err, engine.ErrServiceTrust)
	a.Zero(d.verified.Load())
	y, err := d.redeem(ctx, ws.join(), ws.id, l.id(), link, d.verify(l))
	a.NoError(err)
	t.Cleanup(y.Interrupt)
	got := receiveRelay(t, waiting)
	a.NoError(got.err)
	x := got.chat
	t.Cleanup(x.Interrupt)
	a.True(x.SameSession(y))
	brokerPairMessage(t, x, y)
	one, two := mutualBrokerPair(t, x, y)
	a.NoError(x.CommitPair(one))
	a.NoError(y.CommitPair(two))
	before := relaySession(t, l, x)
	a.True(before.Pool == relaySession(t, d, y).Pool)
	third := ws.user(t)
	_, err = third.redeem(ctx, ws.join(), ws.id, l.id(), link, third.verify(l))
	var refusal *relayconn.RefusalError
	a.ErrorAs(err, &refusal)
	a.Equal(relaywire.NotFound, refusal.Reason)
	a.Zero(third.verified.Load())
	left, err := l.selectRelay(ctx, d.id(), wss.target, relayDirections{listen: true}, l.pinned(d))
	a.NoError(err)
	defer left.close()
	readyRelay(t, left)
	standing := <-wss.sockets // standing listener remains available for New
	right, err := d.selectRelay(ctx, l.id(), ws.join(), relayDirections{dial: true}, d.pinned(l))
	a.NoError(err)
	defer right.close()
	a.NoError(first.Close())
	waitRelayLoss(t, x, y)
	ll, err := left.interrupted(ctx, x, true)
	a.NoError(err)
	dd, err := right.interrupted(ctx, y, true)
	a.NoError(err)
	in := relayRun(ll)
	select {
	case i := <-ll.listening:
		a.Zero(i)
	case failed := <-in:
		t.Fatalf("first pool registration failed: %v", failed.err)
	case <-ctx.Done():
		t.Fatal("pool listener not ready")
	}
	dial, err := dd.run()
	a.NoError(err)
	t.Cleanup(dial.Interrupt)
	listen := receiveRelay(t, in)
	a.NoError(listen.err)
	t.Cleanup(listen.chat.Interrupt)
	a.True(listen.chat.SameSession(dial))
	a.Equal(x.id, dial.id)
	a.Equal(int32(2), l.verified.Load())
	a.Equal(int32(2), d.verified.Load())
	after := relaySession(t, d, dial)
	a.True(after.Generation == before.Generation && after.Pool != before.Pool)
	brokerPairMessage(t, dial, listen.chat)
	a.Equal(peerstate.Dialer, after.LastRole)
	_, err = d.selectRelay(ctx, third.id(), ws.join(), relayDirections{dial: true}, d.pinned(third))
	a.ErrorIs(err, ErrPeerKeyMismatch)
	a.Equal(int32(2), d.verified.Load())

	// Drop the pool leg, then model an idle day with persisted UTC
	// evidence. Both roles kept their continuation-only preference.
	pool := <-wss.sockets
	a.NoError(pool.Close())
	waitRelayLoss(t, listen.chat, dial)
	for _, side := range []struct {
		route *relayRoute
		chat  BrokerChat
	}{{left, listen.chat}, {right, dial}} {
		o := side.route.local.peers.owner
		key := peerstate.ID(side.chat.id)
		a.NoError(o.port.Apply(nil, func(ledger *peerstate.Ledger) error {
			entry := ledger.Sessions[key]
			if entry == nil || entry.State != peerstate.Detached {
				return peerstate.ErrOwner
			}
			old := peerstate.FromUTC(time.Now().Add(-peerstate.IdleLimit - time.Minute).UnixNano())
			entry.Created, entry.Attached, entry.Ended = old, old, old
			entry.Checkpoint = peerstate.Stamp{}
			return nil
		}))
		_, err = side.route.interrupted(ctx, side.chat, true)
		a.ErrorIs(err, peerstate.ErrEligibility)
		a.True(localState(t, o).Sessions[key].Pool == (peerstate.Root{}))
	}
	fresh, remote := relayChat(t, ctx, left, right)
	a.NotEqual(x.id, fresh.id)
	a.Equal(before.Generation, relaySession(t, l, fresh).Generation)
	a.Equal(before.Generation, relaySession(t, d, remote).Generation)
	a.Equal(int32(3), l.verified.Load())
	a.Equal(int32(3), d.verified.Load())

	// The right deployment and first pool token lead to a responder
	// with a different, valid identity. No approval or fallback is due.
	a.NoError(standing.Close())
	waitRelayLoss(t, fresh, remote)
	detached := relaySession(t, d, remote)
	a.Equal(peerstate.Detached, detached.State)
	slot := registerPoolSlot(t, ctx, left, relaySession(t, l, fresh).Pool, 0)
	retry, err := right.interrupted(ctx, remote, true)
	a.NoError(err)
	result := relayRun(retry)
	_, err = slot.Accept(ctx)
	a.NoError(err)
	a.NoError(slot.SetDeadline(time.Now().Add(5 * time.Second)))
	raw, err := slot.readFrame(exactFrame(clientSize))
	a.NoError(err)
	firstHello, err := parseHello(raw)
	a.NoError(err)
	pending, second, proof, err := testPolicy(freshKey(t), d.id()).respond(ctx, firstHello)
	a.NoError(err)
	defer pending.discard()
	a.NoError(writeFrame(slot, second))
	a.NoError(writeFrame(slot, proof))
	failed := receiveRelay(t, result)
	a.ErrorIs(failed.err, ErrPeerKeyMismatch)
	a.Zero(failed.chat)
	a.Equal(retryStop, retry.next.action)
	a.Equal(int32(3), d.verified.Load())
	a.True(detached == relaySession(t, d, remote))
	raw, err = slot.ReadBytes()
	a.Error(err)
	a.Empty(raw, "dialer sent a frame after peer mismatch")
}

// Both access-controlled legs, TLS pin, hybrid peer verification,
// ledger commits and an actual transport drop. Exclude initial pairing
// and rate charges on repeated calls from one synthetic source.
func BenchmarkRelayContinue(b *testing.B) {
	a := require.New(b)
	wss, ws := privateWebSockets(b)
	l, d := wss.user(b), ws.user(b)
	l.pool.shutdown()
	l.pool = measurementPool()
	ctx, cancel := context.WithTimeout(b.Context(), 5*time.Minute)
	defer cancel()
	offer := uint64(time.Now().Unix()) + 120
	dest := advertiseWS(b, l, ws, offer)
	link, waiting, err := l.invite(ctx, wss.target, wss.id, d.id(), offer, l.verify(d), &dest)
	a.NoError(err)
	y, err := d.redeem(ctx, ws.join(), ws.id, l.id(), link, d.verify(l))
	a.NoError(err)
	got := receiveRelay(b, waiting)
	a.NoError(got.err)
	x := got.chat
	pairDirect(b, x.r, y.r, establishPair)
	id := x.id
	sock := <-wss.sockets
	left, err := l.selectRelay(ctx, d.id(), wss.target, relayDirections{listen: true}, l.pinned(d))
	a.NoError(err)
	defer left.close()
	readyRelay(b, left)
	<-wss.sockets
	right, err := d.selectRelay(ctx, l.id(), ws.join(), relayDirections{dial: true}, d.pinned(l))
	a.NoError(err)
	defer right.close()
	b.ReportAllocs()
	for b.Loop() {
		if err := sock.Close(); err != nil {
			b.Fatal(err)
		}
		waitRelayLoss(b, x, y)
		ll, err := left.interrupted(ctx, x, true)
		if err != nil {
			b.Fatal(err)
		}
		dd, err := right.interrupted(ctx, y, true)
		if err != nil {
			b.Fatal(err)
		}
		in := relayRun(ll)
		select {
		case i := <-ll.listening:
			if i != 0 {
				b.Fatal("unexpected pool index")
			}
		case v := <-in:
			b.Fatalf("pool registration: %v", v.err)
		case <-ctx.Done():
			b.Fatal(ctx.Err())
		}
		sock = <-wss.sockets
		y, err = dd.run()
		if err != nil {
			b.Fatal(err)
		}
		got = receiveRelay(b, in)
		x = got.chat
		if got.err != nil || x.id != id || !x.SameSession(y) {
			b.Fatalf("continuation failed: %v", got.err)
		}
	}
	x.Interrupt()
	y.Interrupt()
}
