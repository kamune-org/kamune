//go:build kamune_v3_integration

package client_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

func endpoint(t *testing.T, ctx context.Context, app uint8) (*client.V3Client, clienttest.Adapter) {
	t.Helper()
	return openProfile(t, ctx, app, client.V3StorageRequest{Mode: client.V3Incognito})
}

func openProfile(t *testing.T, ctx context.Context, app uint8, store client.V3StorageRequest) (*client.V3Client, clienttest.Adapter) {
	t.Helper()
	a := require.New(t)
	c, err := client.NewV3(ctx, app, relayconn.PublicV3Relay(), client.V3Keychain{})
	a.NoError(err)
	t.Cleanup(func() { a.NoError(c.Close()) })
	return c, selectProfile(t, ctx, c, store)
}

func selectProfile(t testing.TB, ctx context.Context, c *client.V3Client, store client.V3StorageRequest) clienttest.Adapter {
	t.Helper()
	a := require.New(t)
	s, err := c.Select(store)
	a.NoError(err)
	var password []byte
	if store.Mode != client.V3Incognito {
		password = []byte("synthetic chat store")
	}
	ready, err := c.Submit(s.ID(), password, false, false)
	a.NoError(err)
	return clienttest.Adapter{Ready: ready, Contact: strings.Repeat("0a", 16),
		Open: func(r client.V3ChatRequest) client.V3ChatHandle {
			h, err := c.StartChat(r)
			a.NoError(err)
			return h
		},
		Verify: func() {
			q, err := c.Next(ctx)
			a.NoError(err)
			a.NoError(c.Answer(q.ID, true))
		},
		Command: func(cmd client.V3ChatCommand) { a.NoError(c.ChatCommand(cmd)) },
		Next: func(h client.V3ChatHandle) client.V3ChatEvent {
			e, err := c.NextChat(ctx, h.ProfileID, h.ChatID)
			a.NoError(err)
			return e
		},
		History: func() client.V3History {
			h, err := c.History(ready.ProfileID)
			a.NoError(err)
			return h
		},
	}
}

func TestV3Workflow(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	_, one := endpoint(t, ctx, client.Bus)
	_, two := endpoint(t, ctx, client.Daemon)
	clienttest.Exercise(t, ctx, one, two)
}

func TestV3DurablePairAndReconnect(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	store := client.V3StorageRequest{Mode: client.V3Create, Path: filepath.Join(t.TempDir(), "chat")}
	c, one := openProfile(t, ctx, client.Bus, store)
	_, two := endpoint(t, ctx, client.Daemon)
	clienttest.Exercise(t, ctx, one, two)
	history := one.History()
	stale, err := c.BeginRevoke(one.Ready.ProfileID, one.Contact)
	a.NoError(err)
	a.NoError(c.Close())

	store.Mode = client.V3Reopen
	d, reopened := openProfile(t, ctx, client.Terminal, store)
	a.NotEqual(one.Ready.ProfileID, reopened.Ready.ProfileID)
	a.Equal(one.Ready.OwnFingerprint, reopened.Ready.OwnFingerprint)
	a.Equal(history, reopened.History())
	profile := reopened.Ready.ProfileID
	a.ErrorIs(d.ConfirmRevoke(profile, stale.ID, true), client.ErrV3Selection)
	q, err := d.BeginRevoke(profile, one.Contact)
	a.NoError(err)
	a.Equal(two.Ready.OwnFingerprint, q.Peer)
	a.NoError(d.ConfirmRevoke(profile, q.ID, true))
	a.Equal(history, reopened.History())
}

type managedChat struct {
	c  *client.V3Client
	ui clienttest.Adapter
	h  client.V3ChatHandle
}

func (m *managedChat) command(op, id string) error {
	return m.c.ChatCommand(client.V3ChatCommand{
		ProfileID: m.h.ProfileID, ChatID: m.h.ChatID, Action: op, RequestID: id,
	})
}

func (m *managedChat) next(t testing.TB, kind string) client.V3ChatEvent {
	t.Helper()
	e := m.ui.Next(m.h)
	require.New(t).Equal(kind, e.Kind)
	return e
}

func (m *managedChat) open(addr string, listen, resume bool) {
	prev := ""
	if resume {
		prev = m.h.ChatID
	}
	m.h = m.ui.Open(client.V3ChatRequest{ProfileID: m.ui.Ready.ProfileID,
		ContactID: m.ui.Contact, Listen: listen, Address: addr, Previous: prev, DenyFallback: true})
}

func connected(t *testing.T) (managedChat, managedChat, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	t.Cleanup(cancel)
	l, a := endpoint(t, ctx, client.Terminal)
	r, b := endpoint(t, ctx, client.Daemon)
	x, y := managedChat{c: l, ui: a}, managedChat{c: r, ui: b}
	x.open("127.0.0.1:0", true, false)
	addr, cut := clienttest.Forward(t, ctx, x.h.Address)
	y.open(addr, false, false)
	y.ui.Verify()
	x.ui.Verify()
	x.next(t, "new")
	y.next(t, "new")
	return x, y, cut
}

func TestV3WorkflowPairRefused(t *testing.T) {
	for _, op := range []string{"decline_pair", "cancel_pair"} {
		t.Run(op, func(t *testing.T) {
			a := require.New(t)
			x, y, cut := connected(t)
			a.NoError(x.command("pair", ""))
			a.NoError(y.command("pair", ""))
			q, r := x.next(t, "pair_request"), y.next(t, "pair_request")
			a.ErrorIs(x.command("approve_pair", r.RequestID), client.ErrV3Selection)
			a.NoError(x.command("approve_pair", q.RequestID))
			a.ErrorIs(x.command("approve_pair", q.RequestID), client.ErrV3Selection)
			id := r.RequestID
			if op == "cancel_pair" {
				id = ""
			}
			a.NoError(y.command(op, id))
			y.next(t, "pair_canceled")
			x.next(t, "pair_failed")
			a.Error(y.command("approve_pair", r.RequestID))
			a.NoError(x.command("send", ""))
			y.next(t, "message")
			cut()
			x.next(t, "closed")
			y.next(t, "closed")
			_, err := x.c.StartChat(client.V3ChatRequest{ProfileID: x.h.ProfileID,
				ContactID: x.h.ContactID, Previous: x.h.ChatID, Listen: true, Address: "127.0.0.1:0"})
			a.ErrorIs(err, client.ErrV3Chat)
		})
	}
}

func TestV3WorkflowSelectedReconnect(t *testing.T) {
	for _, selectedListener := range []bool{true, false} {
		a := require.New(t)
		x, y, cut := connected(t)
		a.NoError(y.command("pair", ""))
		a.NoError(x.command("approve_pair", x.next(t, "pair_request").RequestID))
		a.NoError(y.command("approve_pair", y.next(t, "pair_request").RequestID))
		x.next(t, "paired")
		y.next(t, "paired")
		cut()
		x.next(t, "interrupted")
		y.next(t, "interrupted")
		old := x
		req := client.V3ChatRequest{ProfileID: x.h.ProfileID, ContactID: strings.Repeat("11", 16),
			Address: "127.0.0.1:0", Previous: x.h.ChatID, Listen: true}
		_, err := x.c.StartChat(req)
		a.ErrorIs(err, client.ErrV3Chat)
		x.open("127.0.0.1:0", true, selectedListener)
		y.open(x.h.Address, false, !selectedListener)
		y.ui.Verify()
		x.ui.Verify()
		x.next(t, "handshake_rejected")
		y.next(t, "handshake_rejected")
		if selectedListener {
			a.ErrorIs(old.command("send", ""), client.ErrV3Chat)
		}
		a.Empty(x.ui.History().Conversations)
		a.Empty(y.ui.History().Conversations)
	}
}

func TestV3WorkflowInvalidation(t *testing.T) {
	a := require.New(t)
	x, y, _ := connected(t)
	a.NoError(x.command("pair", ""))
	q := x.next(t, "pair_request")
	r := y.next(t, "pair_request")
	s, err := x.c.Select(client.V3StorageRequest{Mode: client.V3Incognito})
	a.NoError(err)
	_, err = s.Unlock(nil)
	a.NoError(err)
	a.ErrorIs(x.command("approve_pair", q.RequestID), client.ErrV3Selection)
	y.next(t, "pair_failed")
	a.Error(y.command("approve_pair", r.RequestID))
	a.NotEqual(x.c.Active().Identity(), y.c.Active().Identity())
}

func TestV3WorkflowRevoke(t *testing.T) {
	a := require.New(t)
	x, y, _ := connected(t)
	_, err := x.c.BeginRevoke(x.h.ProfileID, x.h.ContactID)
	a.ErrorIs(err, client.ErrV3Selection)
	a.NoError(x.command("pair", ""))
	a.NoError(x.command("approve_pair", x.next(t, "pair_request").RequestID))
	a.NoError(y.command("approve_pair", y.next(t, "pair_request").RequestID))
	x.next(t, "paired")
	y.next(t, "paired")
	q, err := x.c.BeginRevoke(x.h.ProfileID, x.h.ContactID)
	a.NoError(err)
	a.Equal(y.ui.Ready.OwnFingerprint, q.Peer)
	a.NoError(y.command("send", ""))
	a.Eventually(func() bool { return len(x.ui.History().Conversations) == 1 }, time.Second, 10*time.Millisecond)
	a.NoError(x.c.ConfirmRevoke(x.h.ProfileID, q.ID, true))
	a.ErrorIs(x.c.ConfirmRevoke(x.h.ProfileID, q.ID, true), client.ErrV3Selection)
	_, err = x.c.NextChat(t.Context(), x.h.ProfileID, x.h.ChatID)
	a.ErrorIs(err, client.ErrV3Chat)
	a.ErrorIs(x.command("pair", ""), client.ErrV3Chat)
}
