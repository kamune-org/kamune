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

func endpoint(t *testing.T, ctx context.Context, app uint8) (*client.Client, clienttest.Adapter) {
	t.Helper()
	return openProfile(t, ctx, app, client.StorageRequest{Mode: client.Incognito})
}

func openProfile(t *testing.T, ctx context.Context, app uint8, store client.StorageRequest) (*client.Client, clienttest.Adapter) {
	t.Helper()
	a := require.New(t)
	c, err := client.New(ctx, app, relayconn.PublicRelay(), client.Keychain{})
	a.NoError(err)
	t.Cleanup(func() { a.NoError(c.Close()) })
	return c, selectProfile(t, ctx, c, store)
}

func selectProfile(t testing.TB, ctx context.Context, c *client.Client, store client.StorageRequest) clienttest.Adapter {
	t.Helper()
	a := require.New(t)
	s, err := c.Select(store)
	a.NoError(err)
	var password []byte
	if store.Mode != client.Incognito {
		password = []byte("synthetic chat store")
	}
	ready, err := c.Submit(s.ID(), password, false, false)
	a.NoError(err)
	return clienttest.Adapter{Ready: ready, Contact: strings.Repeat("0a", 16),
		Open: func(r client.ChatRequest) client.ChatHandle {
			h, err := c.StartChat(r)
			a.NoError(err)
			return h
		},
		Verify: func() {
			q, err := c.Next(ctx)
			a.NoError(err)
			a.NoError(c.Answer(q.ID, true))
		},
		Command: func(cmd client.ChatCommand) { a.NoError(c.ChatCommand(cmd)) },
		Next: func(h client.ChatHandle) client.ChatEvent {
			e, err := c.NextChat(ctx, h.ProfileID, h.ChatID)
			a.NoError(err)
			return e
		},
		History: func() client.History {
			h, err := c.History(ready.ProfileID)
			a.NoError(err)
			return h
		},
	}
}

func TestWorkflow(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	_, one := endpoint(t, ctx, client.Bus)
	_, two := endpoint(t, ctx, client.Daemon)
	clienttest.Exercise(t, ctx, one, two)
}

func TestDurablePairAndReconnect(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	store := client.StorageRequest{Mode: client.Create, Path: filepath.Join(t.TempDir(), "chat")}
	c, one := openProfile(t, ctx, client.Bus, store)
	_, two := endpoint(t, ctx, client.Daemon)
	clienttest.Exercise(t, ctx, one, two)
	history := one.History()
	stale, err := c.BeginRevoke(one.Ready.ProfileID, one.Contact)
	a.NoError(err)
	a.NoError(c.Close())

	store.Mode = client.Reopen
	d, reopened := openProfile(t, ctx, client.Terminal, store)
	a.NotEqual(one.Ready.ProfileID, reopened.Ready.ProfileID)
	a.Equal(one.Ready.OwnFingerprint, reopened.Ready.OwnFingerprint)
	a.Equal(history, reopened.History())
	profile := reopened.Ready.ProfileID
	a.ErrorIs(d.ConfirmRevoke(profile, stale.ID, true), client.ErrSelection)
	q, err := d.BeginRevoke(profile, one.Contact)
	a.NoError(err)
	a.Equal(two.Ready.OwnFingerprint, q.Peer)
	a.NoError(d.ConfirmRevoke(profile, q.ID, true))
	a.Equal(history, reopened.History())
}

type managedChat struct {
	c  *client.Client
	ui clienttest.Adapter
	h  client.ChatHandle
}

func (m *managedChat) command(op, id string) error {
	return m.c.ChatCommand(client.ChatCommand{
		ProfileID: m.h.ProfileID, ChatID: m.h.ChatID, Action: op, RequestID: id,
	})
}

func (m *managedChat) next(t testing.TB, kind string) client.ChatEvent {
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
	m.h = m.ui.Open(client.ChatRequest{ProfileID: m.ui.Ready.ProfileID,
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

func TestWorkflowPairRefused(t *testing.T) {
	for _, op := range []string{"decline_pair", "cancel_pair"} {
		t.Run(op, func(t *testing.T) {
			a := require.New(t)
			x, y, cut := connected(t)
			a.NoError(x.command("pair", ""))
			a.NoError(y.command("pair", ""))
			q, r := x.next(t, "pair_request"), y.next(t, "pair_request")
			a.ErrorIs(x.command("approve_pair", r.RequestID), client.ErrSelection)
			a.NoError(x.command("approve_pair", q.RequestID))
			a.ErrorIs(x.command("approve_pair", q.RequestID), client.ErrSelection)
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
			_, err := x.c.StartChat(client.ChatRequest{ProfileID: x.h.ProfileID,
				ContactID: x.h.ContactID, Previous: x.h.ChatID, Listen: true, Address: "127.0.0.1:0"})
			a.ErrorIs(err, client.ErrChat)
		})
	}
}

func TestWorkflowSelectedReconnect(t *testing.T) {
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
		req := client.ChatRequest{ProfileID: x.h.ProfileID, ContactID: strings.Repeat("11", 16),
			Address: "127.0.0.1:0", Previous: x.h.ChatID, Listen: true}
		_, err := x.c.StartChat(req)
		a.ErrorIs(err, client.ErrChat)
		x.open("127.0.0.1:0", true, selectedListener)
		y.open(x.h.Address, false, !selectedListener)
		y.ui.Verify()
		x.ui.Verify()
		x.next(t, "handshake_rejected")
		y.next(t, "handshake_rejected")
		if selectedListener {
			a.ErrorIs(old.command("send", ""), client.ErrChat)
		}
		a.Empty(x.ui.History().Conversations)
		a.Empty(y.ui.History().Conversations)
	}
}

func TestWorkflowInvalidation(t *testing.T) {
	a := require.New(t)
	x, y, _ := connected(t)
	before := x.c.Active().Identity()
	a.NoError(x.command("pair", ""))
	q := x.next(t, "pair_request")
	r := y.next(t, "pair_request")
	s, err := x.c.Select(client.StorageRequest{Mode: client.Incognito})
	a.NoError(err)
	_, err = s.Unlock(nil)
	a.NoError(err)
	a.ErrorIs(x.command("approve_pair", q.RequestID), client.ErrSelection)
	y.next(t, "pair_failed")
	a.Error(y.command("approve_pair", r.RequestID))
	a.NotEqual(before, x.c.Active().Identity())
}

func TestWorkflowIncognitoSwitch(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	store := client.StorageRequest{Mode: client.Create, Path: filepath.Join(t.TempDir(), "profile")}
	c, original := openProfile(t, ctx, client.Bus, store)
	_, remote := endpoint(t, ctx, client.Daemon)
	clienttest.Exercise(t, ctx, original, remote)
	profile := original.Ready.ProfileID
	contacts, err := c.Contacts(profile)
	a.NoError(err)
	a.Len(contacts.Contacts, 1)
	a.True(contacts.Contacts[0].Paired)
	history := original.History()
	_, err = c.Settings(profile, &client.Settings{LocalName: "work"})
	a.NoError(err)
	ready, err := c.Active().Ready()
	a.NoError(err)
	a.Equal(original.Ready.OwnFingerprint, ready.OwnFingerprint)

	// Leave a listener open and a different contact awaiting approval.
	listening := managedChat{c: c, ui: original}
	listening.open("127.0.0.1:0", true, false)
	other := managedChat{c: c, ui: original}
	other.ui.Contact = strings.Repeat("0b", 16)
	other.open("127.0.0.1:0", true, false)
	d, guest := endpoint(t, ctx, client.Daemon)
	dialer := managedChat{c: d, ui: guest}
	dialer.open(other.h.Address, false, false)
	guest.Verify()
	stale, err := c.NextFor(ctx, profile)
	a.NoError(err)
	a.Equal(other.h.ChatID, stale.ChatID)

	private := selectProfile(t, ctx, c, client.StorageRequest{Mode: client.Incognito})
	a.NotEqual(ready.OwnFingerprint, private.Ready.OwnFingerprint)
	a.Error(c.Answer(stale.ID, true))
	a.ErrorIs(listening.command("close", ""), client.ErrSelection)
	_, err = c.History(profile)
	a.ErrorIs(err, client.ErrSelection)
	empty, err := c.Contacts(private.Ready.ProfileID)
	a.NoError(err)
	a.Empty(empty.Contacts)
	a.Empty(private.History().Conversations)
	settings, err := c.Settings(private.Ready.ProfileID, nil)
	a.NoError(err)
	a.Empty(settings.LocalName)

	// Reuse the local contact label with a different identity. Its
	// pairing and messages must disappear with this ephemeral owner.
	_, visitor := endpoint(t, ctx, client.Daemon)
	clienttest.Exercise(t, ctx, private, visitor)
	store.Mode = client.Reopen
	back := selectProfile(t, ctx, c, store)
	a.Equal(ready.OwnFingerprint, back.Ready.OwnFingerprint)
	a.NotEqual(profile, back.Ready.ProfileID)
	a.Error(c.Answer(stale.ID, true))
	_, err = c.Contacts(private.Ready.ProfileID)
	a.ErrorIs(err, client.ErrSelection)
	got, err := c.Contacts(back.Ready.ProfileID)
	a.NoError(err)
	a.Equal(contacts, got)
	a.Equal(history, back.History())
	settings, err = c.Settings(back.Ready.ProfileID, nil)
	a.NoError(err)
	a.Equal("work", settings.LocalName)
}

func TestWorkflowFailedPinCommit(t *testing.T) {
	for _, role := range []string{"dialer", "listener"} {
		t.Run(role, func(t *testing.T) {
			a := require.New(t)
			x, y, _ := connected(t)
			a.NoError(y.command("send", ""))
			x.next(t, "message")
			a.NoError(x.command("close", ""))
			y.next(t, "closed")
			profile := x.h.ProfileID
			before, err := x.c.Contacts(profile)
			a.NoError(err)
			a.Len(before.Contacts, 1)
			history := x.ui.History()
			// Approval cannot enroll a pinned identity under a second
			// contact. Exercise a real failed commit on either role.
			x.ui.Contact = strings.Repeat("0b", 16)
			listener, dialer := &x, &y
			if role == "dialer" {
				listener, dialer = dialer, listener
			}
			listener.open("127.0.0.1:0", true, false)
			dialer.open(listener.h.Address, false, false)
			dialer.ui.Verify()
			if role == "listener" {
				listener.ui.Verify()
			}
			failed := x.next(t, "failed")
			a.Empty(failed.SessionID)
			a.False(failed.Paired)
			a.True(y.ui.Next(y.h).Terminal())
			after, err := x.c.Contacts(profile)
			a.NoError(err)
			a.Equal(before, after)
			a.Equal(history, x.ui.History())
		})
	}
}

func TestWorkflowRevoke(t *testing.T) {
	a := require.New(t)
	x, y, _ := connected(t)
	_, err := x.c.BeginRevoke(x.h.ProfileID, x.h.ContactID)
	a.ErrorIs(err, client.ErrSelection)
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
	a.ErrorIs(x.c.ConfirmRevoke(x.h.ProfileID, q.ID, true), client.ErrSelection)
	_, err = x.c.NextChat(t.Context(), x.h.ProfileID, x.h.ChatID)
	a.ErrorIs(err, client.ErrChat)
	a.ErrorIs(x.command("pair", ""), client.ErrChat)
}
