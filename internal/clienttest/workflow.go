//go:build kamune_v3_integration

// Package clienttest runs the same transport-loss scenario through
// the real client adapters, with a loopback forwarding socket.
package clienttest

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/client"
)

type Adapter struct {
	Client  *client.V3Client
	Invite  func(client.V3InvitationRequest, string) client.V3ChatHandle
	Share   func(client.V3ChatHandle) string
	Resume  func(client.V3ChatHandle) client.V3ChatHandle
	Open    func(client.V3ChatRequest) client.V3ChatHandle
	Verify  func()
	Next    func(client.V3ChatHandle) client.V3ChatEvent
	Command func(client.V3ChatCommand)
	History func() client.V3History
	Contact string
	Ready   client.V3Ready
}

// Break the actual carrier in both directions. An application
// Disconnect or Interrupt deliberately isn't a retryable loss.
func Forward(t *testing.T, ctx context.Context, dst string) (string, func()) {
	t.Helper()
	a := require.New(t)
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp4", "127.0.0.1:0")
	a.NoError(err)
	life, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	context.AfterFunc(life, func() { _ = ln.Close() })
	go func() {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = in.Close() }()
		out, err := new(net.Dialer).DialContext(life, "tcp4", dst)
		if err != nil {
			return
		}
		defer func() { _ = out.Close() }()
		context.AfterFunc(life, func() { _ = in.Close(); _ = out.Close() })
		go func() { _, _ = io.Copy(in, out); stop() }()
		_, _ = io.Copy(out, in)
		stop()
	}()
	return ln.Addr().String(), stop
}

func (a Adapter) open(listen bool, addr, prior string) client.V3ChatHandle {
	return a.Open(client.V3ChatRequest{ProfileID: a.Ready.ProfileID,
		ContactID: a.Contact, Address: addr, Listen: listen, Previous: prior})
}

func (h endpoint) command(action, id, text string) {
	h.Command(client.V3ChatCommand{ProfileID: h.Ready.ProfileID,
		ChatID: h.handle.ChatID, Action: action, RequestID: id, Text: text})
}

type endpoint struct {
	handle client.V3ChatHandle
	Adapter
}

func (h endpoint) next(t *testing.T, kind string) client.V3ChatEvent {
	t.Helper()
	a := require.New(t)
	e := h.Next(h.handle)
	a.Equal(kind, e.Kind)
	a.Equal(h.Ready.ProfileID, e.ProfileID)
	a.Equal(h.Contact, e.ContactID)
	a.Equal(h.handle.ChatID, e.ChatID)
	return e
}

func Exercise(t *testing.T, ctx context.Context, one, two Adapter) {
	t.Helper()
	a := require.New(t)
	l := endpoint{Adapter: one, handle: one.open(true, "127.0.0.1:0", "")}
	addr, cut := Forward(t, ctx, l.handle.Address)
	r := endpoint{Adapter: two, handle: two.open(false, addr, "")}
	r.Verify()
	l.Verify()
	before := l.next(t, "new")
	a.False(before.Paired)
	a.NotEmpty(before.SessionID)
	a.Equal(before.SessionID, r.next(t, "new").SessionID)
	r.command("pair", "", "")
	x, y := l.next(t, "pair_request"), r.next(t, "pair_request")
	a.NotEmpty(x.RequestID)
	a.NotEqual(x.RequestID, y.RequestID)
	a.Equal(one.Ready.OwnFingerprint, x.Own)
	a.Equal(two.Ready.OwnFingerprint, x.Peer)
	a.Equal(x.Own, y.Peer)
	a.Equal(x.Peer, y.Own)
	l.command("approve_pair", x.RequestID, "")
	l.command("send", "", "still deciding")
	a.Equal("still deciding", string(r.next(t, "message").Data))
	r.command("approve_pair", y.RequestID, "")
	a.True(l.next(t, "paired").Paired)
	a.True(r.next(t, "paired").Paired)
	cut()
	l.next(t, "interrupted")
	r.next(t, "interrupted")

	oldL, oldR := l.handle.ChatID, r.handle.ChatID
	r.handle = r.open(true, "127.0.0.1:0", oldR)
	l.handle = l.open(false, r.handle.Address, oldL)
	a.NotEqual(oldL, l.handle.ChatID)
	a.NotEqual(oldR, r.handle.ChatID)
	l.Verify()
	r.Verify()
	for _, h := range []endpoint{l, r} {
		e := h.next(t, "continued")
		a.True(e.Paired)
		a.Equal(before.SessionID, e.SessionID)
	}
	r.command("send", "", "after reconnect")
	a.Equal("after reconnect", string(l.next(t, "message").Data))
	for _, h := range []endpoint{l, r} {
		history := h.History()
		a.Len(history.Conversations, 1)
		thread := history.Conversations[0]
		a.Equal(before.SessionID, thread.SessionID)
		a.Len(thread.Messages, 2)
		a.Greater(thread.Messages[1].Owner, thread.Messages[0].Owner)
	}
	l.command("close", "", "")
	r.next(t, "closed")
}
