//go:build kamune_v3_integration && (darwin || linux || windows)

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

func terminalClient(t *testing.T) *client.Client {
	t.Helper()
	a := require.New(t)
	c, err := client.New(t.Context(), client.Terminal, relayconn.PublicRelay(), client.Keychain{})
	a.NoError(err)
	t.Cleanup(func() { a.NoError(c.Close()) })
	return c
}

func TestTerminalStorage(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	legacy := filepath.Join(dir, "legacy")
	path := filepath.Join(dir, "db")
	t.Setenv("KAMUNE_DB_PATH", legacy)
	a.NoError(os.WriteFile(legacy, []byte("old"), 0600))
	c := terminalClient(t)
	var out bytes.Buffer
	p := scripted(&out, []string{"", "one", "two", "three", "three", "wrong", "three"}, nil)
	for _, name := range []string{"", legacy} {
		_, err := p.open(c, client.StorageRequest{Mode: client.Reopen, Path: name}, nil)
		a.Error(err)
	}
	a.Empty(out.String())
	b, err := os.ReadFile(legacy)
	a.NoError(err)
	a.Equal("old", string(b))
	first, err := p.open(c, client.StorageRequest{Mode: client.Create, Path: path}, nil)
	a.NoError(err)
	a.NoError(c.Close())
	c = terminalClient(t)
	t.Setenv("KAMUNE_DB_PATH", path)
	next, err := p.open(c, client.StorageRequest{Mode: client.Reopen}, nil)
	a.NoError(err)
	a.Equal(first.Identity(), next.Identity())
	a.Contains(out.String(), "do not match")
	a.Contains(out.String(), "did not unlock")
	a.NotContains(out.String(), "three")
	_, err = p.open(c, client.StorageRequest{Mode: client.Reopen}, []byte{})
	a.ErrorIs(err, client.ErrPassphrase)
	a.Same(next, c.Active())
	ready, err := next.Ready()
	a.NoError(err)
	change := scripted(&out, []string{"three", "four", "typo", "three", "four", "four"}, nil)
	a.ErrorIs(change.changePassphrase(c, ready.ProfileID), errNoPassphrase)
	err = change.changePassphrase(c, ready.ProfileID)
	if os.PathSeparator == '\\' && errors.Is(err, engine.ErrSameFileReopen) {
		return
	}
	a.NoError(err)
	a.NotContains(out.String(), "four")
	a.Contains(out.String(), "Passphrase changed")
	fresh, err := p.open(c, client.StorageRequest{Mode: client.Reopen}, []byte("four"))
	a.NoError(err)
	a.Equal(next.Identity(), fresh.Identity())
}

func TestTerminalChat(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var left, right bytes.Buffer
	p, q := scripted(&left, nil, []string{"yes"}), scripted(&right, nil, []string{"yes"})
	terminal := terminalClient(t)
	local, err := p.open(terminal, client.StorageRequest{Mode: client.Incognito}, nil)
	a.NoError(err)
	other, err := q.open(terminalClient(t), client.StorageRequest{Mode: client.Incognito}, nil)
	a.NoError(err)
	dial, err := local.ForContact([16]byte{4})
	a.NoError(err)
	listen, err := other.ForContact([16]byte{6})
	a.NoError(err)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	a.NoError(err)
	addr := ln.Addr().String()
	sent := make(chan error, 1)
	go func() {
		chat, err := dial.Dial(ctx, addr)
		if err == nil {
			defer chat.Interrupt()
			err = chat.Send([]byte("terminal chat"))
		}
		sent <- err
	}()
	var received []byte
	accepted := make(chan error, 1)
	go func() {
		chat, err := listen.Accept(ctx, ln)
		if err == nil {
			defer chat.Interrupt()
			msg, readErr := chat.Next()
			received, err = msg.Data, readErr
		}
		accepted <- err
	}()
	a.NoError(p.compare(ctx, local))
	a.NoError(q.compare(ctx, other))
	a.NoError(<-sent)
	a.NoError(<-accepted)
	a.Equal("terminal chat", string(received))
	own, err := local.Ready()
	a.NoError(err)
	remote, err := other.Ready()
	a.NoError(err)
	a.NoError(p.history(terminal, own.ProfileID))
	a.Contains(left.String(), "terminal chat")
	prefs := scripted(&left, nil, []string{"local", "no"})
	a.NoError(prefs.settings(terminal, own.ProfileID))
	settings, err := terminal.Settings(own.ProfileID, nil)
	a.NoError(err)
	a.True(settings.DisableHistory)
	a.Contains(left.String(), "Your fingerprint\n"+own.OwnFingerprint)
	a.Contains(left.String(), "Peer fingerprint\n"+remote.OwnFingerprint)
	a.Contains(right.String(), "Peer fingerprint\n"+own.OwnFingerprint)
	candidate, err := peercred.Generate()
	a.NoError(err)
	defer candidate.Close()
	wire, err := candidate.Identity().MarshalBinary()
	a.NoError(err)
	r := client.ReplacementRequest{ProfileID: own.ProfileID, ContactID: "04000000000000000000000000000000", Identity: base64.StdEncoding.EncodeToString(wire)}
	ui := scripted(&left, nil, []string{"yes", "replace"})
	ok, err := ui.replace(ctx, terminal, r)
	a.NoError(err)
	a.False(ok)
	ok, err = ui.replace(ctx, terminal, r)
	a.NoError(err)
	a.True(ok)
	pin, err := local.Pinned(ctx, [16]byte{4})
	a.NoError(err)
	a.Equal(candidate.Identity(), pin)
}

func TestTerminalDisplayFailureRejects(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c := terminalClient(t)
	s, err := c.Select(client.StorageRequest{Mode: client.Incognito})
	a.NoError(err)
	p, err := s.Unlock(nil)
	a.NoError(err)
	key, err := peercred.Generate()
	a.NoError(err)
	defer key.Close()
	done := make(chan error, 1)
	go func() {
		done <- p.Prompts().Verify(ctx, peerpin.Contact{2}, p.Identity(), key.Identity(), true, false)
	}()
	out, err := os.CreateTemp(t.TempDir(), "terminal")
	a.NoError(err)
	a.NoError(out.Close())
	ui := prompter{out: out, readLine: func() (string, error) {
		t.Fatal("requested approval with no visible fingerprints")
		return "yes", nil
	}}
	a.Error(ui.compare(ctx, p))
	a.ErrorIs(<-done, peerprompt.ErrRefused)
}

func TestTerminalPairAndReconnect(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	var out bytes.Buffer
	var deferRevoke []func()
	inviting := false
	relay := clienttest.NewRelay(t)
	open := func(contact string) clienttest.Adapter {
		c, err := client.New(ctx, client.Terminal, relay.Client, client.Keychain{})
		a.NoError(err)
		t.Cleanup(func() { a.NoError(c.Close()) })
		answers := []string{"yes", "pair", "yes", "yes", "revoke"}
		if inviting {
			answers = []string{"yes", "pair", "yes", "yes", "recover", "replace"}
		}
		ui := scripted(&out, nil, answers)
		profile, err := ui.open(c, client.StorageRequest{Mode: client.Incognito}, nil)
		a.NoError(err)
		ready, err := profile.Ready()
		a.NoError(err)
		if !inviting {
			relay.Enroll(t, ctx, c)
		}
		deferRevoke = append(deferRevoke, func() {
			a.NoError(ui.revoke(ctx, c, ready.ProfileID, contact))
		})
		return clienttest.Adapter{Ready: ready, Contact: contact, Client: c,
			Invite: func(r client.InvitationRequest, link string) client.ChatHandle {
				bad := r
				bad.Issue, bad.Address, bad.Expires = true, "udp://192.0.2.1:7777", time.Now().Unix()+60
				_, err := c.BeginInvitation(bad, "")
				a.ErrorIs(err, client.ErrRequest)
				prompt := scripted(&out, nil, []string{"approve"})
				h, err := prompt.invitation(ctx, c, r, link)
				a.NoError(err)
				return h
			},
			Share: func(h client.ChatHandle) string {
				var explicit bytes.Buffer
				prompt := scripted(&explicit, nil, []string{"share"})
				a.NoError(prompt.shareInvitation(c, h))
				lines := strings.Split(strings.TrimSpace(explicit.String()), "\n")
				return lines[len(lines)-1]
			},
			Open: func(r client.ChatRequest) client.ChatHandle {
				h, err := ui.openChat(c, r)
				a.NoError(err)
				return h
			},
			Verify: func() {
				a.NoError(ui.compare(ctx, profile))
			},
			Command: func(cmd client.ChatCommand) {
				a.NoError(ui.chatCommand(ctx, c, cmd))
			},
			Next: func(h client.ChatHandle) client.ChatEvent {
				e, err := ui.nextChat(ctx, c, h)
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
	clienttest.Exercise(t, ctx, left, right)
	recoverTerminal(t, left, right)
	a.Contains(out.String(), "Type recover to approve")
	a.Contains(out.String(), "Type replace to approve")
	a.NotContains(out.String(), "kamune://invite/")
	a.Contains(out.String(), "Permanent pairing saved locally.")
	a.Contains(out.String(), "Continued conversation")
	a.Contains(out.String(), left.Ready.OwnFingerprint)
	a.Contains(out.String(), right.Ready.OwnFingerprint)
}

func recoverTerminal(t *testing.T, x, y clienttest.Adapter) {
	t.Helper()
	a := require.New(t)
	q, err := x.Client.BeginRevoke(x.Ready.ProfileID, x.Contact)
	a.NoError(err)
	a.NoError(x.Client.ConfirmRevoke(x.Ready.ProfileID, q.ID, true))
	l := x.Open(client.ChatRequest{ProfileID: x.Ready.ProfileID, ContactID: x.Contact,
		Address: "127.0.0.1:0", Listen: true, Pairing: "recovery"})
	r := y.Open(client.ChatRequest{ProfileID: y.Ready.ProfileID, ContactID: y.Contact,
		Address: l.Address, Pairing: "recovery"})
	decide := func(ui clienttest.Adapter, h client.ChatHandle, kind string) {
		t.Helper()
		e := ui.Next(h)
		a.Equal(kind+"_request", e.Kind)
		ui.Command(client.ChatCommand{ProfileID: h.ProfileID, ChatID: h.ChatID,
			Action: "approve_" + kind, RequestID: e.RequestID})
	}
	y.Verify()
	decide(y, r, "recovery")
	x.Verify()
	decide(x, l, "recovery")
	a.Equal("recovery", x.Next(l).Kind)
	a.Equal("recovery", y.Next(r).Kind)
	x.Command(client.ChatCommand{ProfileID: l.ProfileID, ChatID: l.ChatID, Action: "replace_pair"})
	decide(x, l, "replace")
	decide(y, r, "replace")
	a.True(x.Next(l).Paired)
	a.True(y.Next(r).Paired)
}

func TestEnglishFingerprints(t *testing.T) {
	a := require.New(t)
	clienttest.CheckFingerprints(t, func(q peerprompt.Question) {
		var out bytes.Buffer
		a.NoError(prompter{out: &out}.display(q))
		a.Contains(out.String(), "Peer on the other device")
		a.Contains(out.String(), "Your fingerprint on the other device")
		a.Contains(out.String(), "Your fingerprint\n"+q.Own+
			"\nPeer fingerprint\n"+q.Peer+"\n")
	})
}
