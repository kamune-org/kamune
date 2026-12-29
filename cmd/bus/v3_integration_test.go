//go:build kamune_v3_integration && (darwin || linux || windows)

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"

	"github.com/kamune-org/kamune/cmd/bus/internal/window"
	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

func testV3Service(t *testing.T, ctx context.Context) *v3Session {
	t.Helper()
	a := require.New(t)
	v, err := newV3Service(ctx, relayconn.V3TestClient{})
	a.NoError(err)
	t.Cleanup(func() { a.NoError(v.ServiceShutdown()) })
	return v
}

func TestV3BusStorage(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	legacy := filepath.Join(dir, "legacy")
	path := filepath.Join(dir, "store")
	t.Setenv("KAMUNE_DB_PATH", legacy)
	a.NoError(os.WriteFile(legacy, []byte("original"), 0600))
	v := testV3Service(t, t.Context())
	for _, name := range []string{"", legacy} {
		_, err := v.Select("reopen", name)
		a.Error(err)
		_, err = v.Select("create", name)
		a.ErrorIs(err, os.ErrExist)
	}
	old, err := v.Select("create", path)
	a.NoError(err)
	v.Cancel(old.ID)
	_, err = v.Submit(old.ID, "test", false, false)
	a.ErrorIs(err, client.ErrV3Selection)
	s, err := v.Select("create", path)
	a.NoError(err)
	v.Cancel(old.ID)
	a.Equal(path, s.Path)
	_, err = v.Submit(s.ID, "", false, false)
	a.ErrorIs(err, client.ErrV3Passphrase)
	_, err = os.Lstat(path)
	a.ErrorIs(err, os.ErrNotExist)
	ready, err := v.Submit(s.ID, "test", false, false)
	a.NoError(err)
	a.NotEmpty(ready.OwnFingerprint)
	a.NoError(v.ServiceShutdown())
	t.Setenv("KAMUNE_DB_PATH", path)
	next := testV3Service(t, t.Context())
	s, err = next.Select("reopen", "")
	a.NoError(err)
	a.Equal(path, s.Path)
	again, err := next.Submit(s.ID, "test", false, false)
	a.NoError(err)
	a.NotEqual(ready.ProfileID, again.ProfileID)
	a.Equal(ready.OwnFingerprint, again.OwnFingerprint)
	raw, err := os.ReadFile(legacy)
	a.NoError(err)
	a.Equal("original", string(raw))
}

func TestV3BusComparisonAndChat(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	open := func(ref byte) (*v3Session, client.V3Ready, *peer.V3TestApplication) {
		v := testV3Service(t, ctx)
		s, err := v.Select("incognito", "")
		a.NoError(err)
		ready, err := v.Submit(s.ID, "", false, false)
		a.NoError(err)
		app, err := v.profiles.Active().ForContact([16]byte{ref})
		a.NoError(err)
		return v, ready, app
	}
	left, own, dial := open(1)
	right, other, listen := open(2)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	a.NoError(err)
	addr := ln.Addr().String()
	type result struct {
		chat peer.V3TestBrokerChat
		err  error
	}
	x, y := make(chan result, 1), make(chan result, 1)
	go func() { c, err := listen.Accept(ctx, ln); y <- result{c, err} }()
	go func() { c, err := dial.Dial(ctx, addr); x <- result{c, err} }()
	first, err := window.Comparison(left.profiles.Next(ctx))
	a.NoError(err)
	a.Equal("01000000000000000000000000000000", first.Contact)
	a.Equal(own.OwnFingerprint, first.Own)
	a.Equal(other.OwnFingerprint, first.Peer)
	a.NoError(left.AnswerComparison(first.ID, true))
	second, err := window.Comparison(right.profiles.Next(ctx))
	a.NoError(err)
	a.Equal(first.Peer, second.Own)
	a.Equal(first.Own, second.Peer)
	a.Error(right.AnswerComparison(first.ID, true))
	a.NoError(right.AnswerComparison(second.ID, true))
	l, r := <-x, <-y
	a.NoError(l.err)
	a.NoError(r.err)
	a.NoError(l.chat.Send([]byte("hello")))
	msg, err := r.chat.Next()
	a.NoError(err)
	a.Equal("hello", string(msg.Data))
	h, err := right.History(other.ProfileID)
	a.NoError(err)
	a.Len(h.Conversations, 1)
	a.Equal(own.OwnFingerprint, h.Conversations[0].Peer)
	a.False(h.Conversations[0].Messages[0].Local)
	_, err = left.SaveSettings(own.ProfileID, client.V3Settings{Theme: "dark", DisableHistory: true})
	a.NoError(err)
	a.NoError(l.chat.Send([]byte("not saved locally")))
	_, err = r.chat.Next()
	a.NoError(err)
	h, err = left.History(own.ProfileID)
	a.NoError(err)
	a.Len(h.Conversations[0].Messages, 1)
	h, err = right.History(other.ProfileID)
	a.NoError(err)
	a.Len(h.Conversations[0].Messages, 2)
	s, err := left.Select("incognito", "")
	a.NoError(err)
	fresh, err := left.Submit(s.ID, "", false, false)
	a.NoError(err)
	a.NotEqual(own.OwnFingerprint, fresh.OwnFingerprint)
	_, err = left.History(own.ProfileID)
	a.ErrorIs(err, client.ErrV3Selection)
	_, err = left.SaveSettings(own.ProfileID, client.V3Settings{})
	a.ErrorIs(err, client.ErrV3Selection)
	h, err = left.History(fresh.ProfileID)
	a.NoError(err)
	a.Empty(h.Conversations)
	a.Error(l.chat.Send([]byte("retired")))
	a.Error(left.AnswerComparison(first.ID, true))
}

func TestV3BusRotate(t *testing.T) {
	keyring.MockInit()
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	v := testV3Service(t, t.Context())
	choice, err := v.Select("create", path)
	a.NoError(err)
	ready, err := v.Submit(choice.ID, "old", false, true)
	a.NoError(err)
	a.True(ready.Saved)
	result, err := v.ChangePassphrase(ready.ProfileID, "old", "next", true)
	if os.PathSeparator == '\\' && errors.Is(err, engine.ErrV3Reopen) {
		return
	}
	a.NoError(err)
	a.Equal(client.V3Rotation{Changed: true, Keychain: "saved"}, result)
	a.NoError(v.ServiceShutdown())
	v = testV3Service(t, t.Context())
	choice, err = v.Select("reopen", path)
	a.NoError(err)
	reopened, err := v.Submit(choice.ID, "", true, false)
	a.NoError(err)
	a.Equal(ready.OwnFingerprint, reopened.OwnFingerprint)
	_, err = v.ChangePassphrase(ready.ProfileID, "next", "another", true)
	a.ErrorIs(err, client.ErrV3Selection)
}

func TestV3BusPairAndReconnect(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()

	var deferRevoke []func()
	inviting := false
	relay := clienttest.NewRelay(t)
	open := func(contact string) clienttest.Adapter {
		v, err := newV3Service(ctx, relay.Client)
		a.NoError(err)
		t.Cleanup(func() { a.NoError(v.ServiceShutdown()) })
		s, err := v.Select("incognito", "")
		a.NoError(err)
		ready, err := v.Submit(s.ID, "", false, false)
		a.NoError(err)
		if !inviting {
			relay.Enroll(t, ctx, v.profiles)
		}
		deferRevoke = append(deferRevoke, func() {
			q, err := v.RevokePair(ready.ProfileID, contact)
			a.NoError(err)
			a.NotEmpty(q.Peer)
			a.NoError(v.ConfirmRevocation(ready.ProfileID, q.ID, true))
			a.Error(v.ConfirmRevocation(ready.ProfileID, q.ID, true))
		})
		var selected client.V3ChatHandle
		return clienttest.Adapter{Ready: ready, Contact: contact, Client: v.profiles,
			Invite: func(req client.V3InvitationRequest, link string) client.V3ChatHandle {
				q, err := v.BeginInvitation(req, link)
				a.NoError(err)
				selected, err = v.ConfirmInvitation(req.ProfileID, q.ID, true)
				a.NoError(err)
				return selected
			},
			Share: func(h client.V3ChatHandle) string {
				link, err := v.ShareInvitation(h.ProfileID, h.ChatID)
				a.NoError(err)
				return link
			},
			Resume: func(h client.V3ChatHandle) client.V3ChatHandle {
				next, err := v.ResumeBroker(h.ProfileID, h.ChatID, true)
				a.NoError(err)
				return next
			},
			Open: func(r client.V3ChatRequest) client.V3ChatHandle {
				h, err := v.OpenChat(r)
				a.NoError(err)
				selected = h
				return h
			},
			Verify: func() {
				q, err := v.ChatComparison(selected.ProfileID, selected.ChatID)
				a.NoError(err)
				a.Equal(contact, q.Contact)
				a.NoError(v.AnswerComparison(q.ID, true))
			},
			Command: func(cmd client.V3ChatCommand) {
				a.NoError(v.ChatCommand(cmd))
			},
			Next: func(h client.V3ChatHandle) client.V3ChatEvent {
				e, err := v.NextChat(h.ProfileID, h.ChatID)
				a.NoError(err)
				return e
			},
			History: func() client.V3History {
				h, err := v.History(ready.ProfileID)
				a.NoError(err)
				return h
			},
		}
	}
	left, right := open("01000000000000000000000000000000"), open("02000000000000000000000000000000")
	clienttest.Exercise(t, ctx, left, right)
	relay.Exercise(t, ctx, left, right)
	for _, revoke := range deferRevoke {
		revoke()
	}
	inviting = true
	newPair := func() (clienttest.Adapter, clienttest.Adapter) {
		return open("33000000000000000000000000000000"), open("44000000000000000000000000000000")
	}
	left, right = newPair()
	relay.Invitations(t, left, right)
	left, right = newPair()
	clienttest.BrokerInvitations(t, left, right)
}

func TestV3EnglishFingerprints(t *testing.T) {
	a := require.New(t)
	clienttest.CheckFingerprints(t, func(q peerprompt.Question) {
		got, err := window.Comparison(q, nil)
		a.NoError(err)
		a.Equal(q.Own, got.Own)
		a.Equal(q.Peer, got.Peer)
	})
}
