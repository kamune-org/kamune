//go:build kamune_v3_integration

package clienttest

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// Keep the accepted sockets so the test can break the real carrier
// independently of the peer drivers and count service connections.
type Relay struct {
	clients map[string]*client.V3Client
	live    map[net.Conn]struct{}
	mu      sync.Mutex
	sockets chan net.Conn
	Client  relayconn.V3TestClient
	id      attest.PublicIdentity
	target  engine.V3TestRelayTarget
}

func NewRelay(t *testing.T) *Relay {
	t.Helper()
	return newRelay(t, false, 41)
}

// During automatic rediscovery a dialer can issue many short-lived
// attempts while the listener finishes its pool phase. Observe live
// legs only, without backpressure from the manual test event queue.
func NewWorkflowRelay(t *testing.T) *Relay {
	t.Helper()
	return newRelay(t, true, 41)
}

// NewReplacementRelay has a different public identity and endpoint.
func NewReplacementRelay(t *testing.T) *Relay {
	t.Helper()
	return newRelay(t, true, 43)
}

func newRelay(t *testing.T, automatic bool, seed byte) *Relay {
	t.Helper()
	a := require.New(t)
	d, err := peercred.DeploymentFromSeeds(
		bytes.Repeat([]byte{seed}, 32), bytes.Repeat([]byte{seed + 1}, 32))
	a.NoError(err)
	t.Cleanup(d.Close)
	h, err := relayhub.New(relayhub.Limits{Sessions: 16, Queue: 8,
		TTLSecs: 60, SessionSecs: 300})
	a.NoError(err)
	access := relayleg.PublicAccess()
	t.Cleanup(access.Close)
	s, err := relayconn.NewService(h, access, d.Relay(), 16,
		admit.Rate{PerSecond: 32, Burst: 32})
	a.NoError(err)
	ctx, stop := context.WithCancel(t.Context())
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp4", "127.0.0.1:0")
	a.NoError(err)
	addr, err := serviceaddr.Parse("tcp://"+ln.Addr().String(),
		serviceaddr.Relay, serviceaddr.Manual)
	a.NoError(err)
	r := &Relay{id: d.Identity(), clients: make(map[string]*client.V3Client),
		sockets: make(chan net.Conn, 32),
		Client:  relayconn.V3TestClient{Access: access},
		target: engine.V3TestRelayTarget{Address: addr, Mode: relaywire.Create,
			Installation: servicepin.Installation{1}}}
	if automatic {
		r.live = make(map[net.Conn]struct{})
	}
	var group sync.WaitGroup
	group.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if automatic {
				r.mu.Lock()
				r.live[conn] = struct{}{}
				r.mu.Unlock()
			} else {
				select {
				case r.sockets <- conn:
				case <-ctx.Done():
					_ = conn.Close()
					return
				}
			}
			group.Go(func() {
				_ = s.Serve(ctx, conn)
				if automatic {
					r.mu.Lock()
					delete(r.live, conn)
					r.mu.Unlock()
				}
			})
		}
	})
	t.Cleanup(func() { stop(); _ = ln.Close(); h.Close(); group.Wait() })
	return r
}

// Establish the service association through an authenticated exchange.
// Cancel the unused invitation without sharing it or enrolling a peer.
func (r *Relay) Enroll(t *testing.T, ctx context.Context, c *client.V3Client) {
	t.Helper()
	a := require.New(t)
	ready, err := c.Active().Ready()
	a.NoError(err)
	r.clients[ready.ProfileID] = c
	b, err := c.Active().ForContact([16]byte{255})
	a.NoError(err)
	life, stop := context.WithCancel(ctx)
	defer stop()
	_, incoming, err := b.Invite(life, r.target, r.id,
		uint64(time.Now().Unix())+60)
	a.NoError(err)
	stop()
	_, err = incoming.Wait()
	a.Error(err)
	<-r.sockets
	// A service pin grants no automatic route for an unpaired contact.
	r.rejectSelection(t, ctx, c, client.V3ChatRequest{ProfileID: ready.ProfileID,
		ContactID:         hex.EncodeToString(bytes.Repeat([]byte{9}, 16)),
		RelayInstallation: hex.EncodeToString(r.target.Installation[:]),
		Listen:            true, Address: r.target.Address.String()})
}

func (r *Relay) rejectSelection(
	t *testing.T, ctx context.Context,
	c *client.V3Client, req client.V3ChatRequest,
) {
	t.Helper()
	a := require.New(t)
	h, err := c.StartChat(req)
	a.NoError(err)
	e, err := c.NextChat(ctx, h.ProfileID, h.ChatID)
	a.NoError(err)
	a.Equal("failed", e.Kind)
	a.Empty(r.sockets)
}

func (r *Relay) Exercise(
	t *testing.T, ctx context.Context, one, two Adapter,
) {
	t.Helper()
	a := require.New(t)
	digest, err := r.id.DeploymentFingerprint()
	a.NoError(err)
	constrained, err := r.target.Address.Shared(digest)
	a.NoError(err)
	request := func(v Adapter, listen bool, prev string) client.V3ChatRequest {
		return client.V3ChatRequest{ProfileID: v.Ready.ProfileID,
			ContactID: v.Contact, Address: constrained.String(),
			RelayInstallation: hex.EncodeToString(r.target.Installation[:]),
			Listen:            listen, Previous: prev}
	}
	open := func(left, right string) (endpoint, endpoint) {
		l := endpoint{Adapter: one, handle: one.Open(request(one, true, left))}
		l.next(t, "relay_listening")
		d := endpoint{Adapter: two, handle: two.Open(request(two, false, right))}
		return l, d
	}
	c := r.clients[one.Ready.ProfileID]
	wrong := request(one, true, "")
	wrong.RelayInstallation = hex.EncodeToString(bytes.Repeat([]byte{8}, 16))
	r.rejectSelection(t, ctx, c, wrong)
	digest[0] ^= 1
	changed, err := r.target.Address.Shared(digest)
	a.NoError(err)
	wrongPin := request(one, true, "")
	wrongPin.Address = changed.String()
	r.rejectSelection(t, ctx, c, wrongPin)
	l, d := open("", "")
	d.Verify()
	l.Verify()
	first := l.next(t, "new")
	a.True(first.Paired)
	a.Equal(first.SessionID, d.next(t, "new").SessionID)
	l.command("send", "", "paired relay")
	a.Equal("paired relay", string(d.next(t, "message").Data))
	a.Len(r.sockets, 2)
	a.NoError((<-r.sockets).Close())
	<-r.sockets
	l.next(t, "interrupted")
	d.next(t, "interrupted")
	// Another address, role or installation must not spend this handle.
	req := request(one, true, l.handle.ChatID)
	for _, change := range []func(*client.V3ChatRequest){
		func(v *client.V3ChatRequest) { v.Listen = false },
		func(v *client.V3ChatRequest) {
			v.RelayInstallation = wrong.RelayInstallation
		},
		func(v *client.V3ChatRequest) { v.Address = "tcp://127.0.0.1:1" },
		func(v *client.V3ChatRequest) { v.Address = changed.String() },
		func(v *client.V3ChatRequest) { v.Address = r.target.Address.String() },
		func(v *client.V3ChatRequest) {
			v.RelayInstallation = ""
			v.Address = "127.0.0.1:0"
		},
	} {
		routed := req
		change(&routed)
		_, err := c.StartChat(routed)
		a.ErrorIs(err, client.ErrV3Chat)
	}
	a.Empty(r.sockets)
	// No new comparison or standing registration during pool search.
	l, d = open(l.handle.ChatID, d.handle.ChatID)
	for _, h := range []endpoint{l, d} {
		e := h.next(t, "continued")
		a.True(e.Paired)
		a.Equal(first.SessionID, e.SessionID)
	}
	a.Len(r.sockets, 2)
	d.command("send", "", "relay resumed")
	a.Equal("relay resumed", string(l.next(t, "message").Data))
	for _, h := range []endpoint{l, d} {
		history := h.History()
		a.Len(history.Conversations, 2)
		found := false
		for _, thread := range history.Conversations {
			if thread.SessionID == first.SessionID {
				found = true
				a.Len(thread.Messages, 2)
				a.Greater(thread.Messages[1].Owner, thread.Messages[0].Owner)
			}
		}
		a.True(found)
	}
	l.command("close", "", "")
	_, err = c.StartChat(request(one, true, l.handle.ChatID))
	a.ErrorIs(err, client.ErrV3Chat)
	// RFC009 §9. A lost final frame cannot prove a peer close.
	event := d.Next(d.handle)
	a.Contains([]string{"interrupted", "closed"}, event.Kind)
	if event.Kind == "interrupted" {
		d.command("close", "", "")
	}
}

// The mixed-client test shares a synthetic public deployment through
// the same independent input used for invitation enrollment.
func (r *Relay) Deployment() (string, attest.PublicIdentity) {
	return r.target.Address.String(), r.id
}

func (r *Relay) DropChat(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	require.New(t).Len(r.live, 2)
	for conn := range r.live {
		_ = conn.Close()
	}
}
