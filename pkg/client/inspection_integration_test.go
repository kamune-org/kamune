//go:build kamune_v3_integration

package client_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/pkg/client"
)

func TestSignedMessages(t *testing.T) {
	for _, tc := range []struct {
		name                                   string
		request, disableHistory, switchProfile bool
	}{
		{name: "default", disableHistory: true},
		{name: "after profile switch", disableHistory: true, switchProfile: true},
		{name: "without history", request: true, disableHistory: true},
		{name: "with history", request: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
			defer stop()
			l, one := endpoint(t, ctx, client.Bus)
			r, two := endpoint(t, ctx, client.Daemon)
			if tc.switchProfile {
				old := one.Ready.ProfileID
				a.NoError(l.SetSignedMessages(old, true))
				one = selectProfile(t, ctx, l, client.StorageRequest{Mode: client.Incognito})
				a.ErrorIs(l.SetSignedMessages(old, true), client.ErrSelection)
			}
			x, y := managedChat{c: l, ui: one}, managedChat{c: r, ui: two}
			profile := one.Ready.ProfileID
			a.ErrorIs(l.SetSignedMessages(two.Ready.ProfileID, true), client.ErrSelection)
			if tc.request {
				a.NoError(l.SetSignedMessages(profile, true))
			}
			if tc.disableHistory {
				_, err := l.Settings(profile, &client.Settings{DisableHistory: true})
				a.NoError(err)
			}
			x.open("127.0.0.1:0", true, false)
			// Changing the preference cannot race a previously opened reader.
			a.NoError(l.SetSignedMessages(profile, !tc.request))
			y.open(x.h.Address, false, false)
			two.Verify()
			one.Verify()
			a.Nil(x.next(t, "new").SignedMessage())
			a.Nil(y.next(t, "new").SignedMessage())
			const text = "an exact payload\x00with a newline\n"
			two.Command(client.ChatCommand{ProfileID: y.h.ProfileID, ChatID: y.h.ChatID, Action: "send", Text: text})
			e := x.next(t, "message")
			a.Equal(text, string(e.Data))
			wire, err := json.Marshal(e)
			a.NoError(err)
			plain, err := json.Marshal(client.ChatEvent{ProfileID: profile, ContactID: x.h.ContactID,
				ChatID: x.h.ChatID, Kind: "message", Data: []byte(text)})
			a.NoError(err)
			a.Equal(plain, wire)
			clear(e.Data)
			h := one.History()
			if tc.disableHistory {
				a.Empty(h.Conversations)
			} else {
				a.Len(h.Conversations, 1)
				a.Len(h.Conversations[0].Messages, 1)
				m := h.Conversations[0].Messages[0]
				a.Equal(client.Message{Sent: m.Sent, Stored: m.Stored, Owner: m.Owner, Data: []byte(text)}, m)
			}
			if !tc.request {
				a.Nil(e.SignedMessage())
				return
			}
			wrong := l.Active().Identity()
			signer := r.Active().Identity()
			a.NoError(l.Close())
			a.NoError(r.Close())
			s := e.SignedMessage()
			a.NotNil(s)
			a.Equal(signer, s.Signer)
			a.Equal(text, string(s.Data))
			a.NoError(s.Verify())
			pin, err := signer.MarshalBinary()
			a.NoError(err)
			input := binary.AppendUvarint(bytes.Clone(s.Context), uint64(len(s.Metadata)))
			input = append(input, s.Metadata...)
			input = append(input, s.Data...)
			a.True(ed25519.Verify(pin[2:2+ed25519.PublicKeySize], input, s.Signature))
			for _, change := range []func(*client.SignedMessage){
				func(m *client.SignedMessage) { m.Context[0] ^= 1 },
				func(m *client.SignedMessage) { m.Metadata[0] ^= 1 },
				func(m *client.SignedMessage) { m.Data[0] ^= 1 },
				func(m *client.SignedMessage) { m.Signature[0] ^= 1 },
				func(m *client.SignedMessage) { m.Signer = wrong },
			} {
				changed := e.SignedMessage()
				change(changed)
				a.ErrorIs(changed.Verify(), client.ErrFrameSignature)
				a.Equal(s, e.SignedMessage())
				a.NoError(s.Verify())
			}
		})
	}
}

func (m managedChat) capabilities(t *testing.T, attachment string) client.Capabilities {
	t.Helper()
	v, err := m.c.Capabilities(m.h.ProfileID, m.h.ChatID, attachment)
	require.New(t).NoError(err)
	return v
}

func (m managedChat) advertise(t *testing.T, attachment string, list []client.Capability) {
	t.Helper()
	require.New(t).NoError(m.c.TestAdvertise(m.h.ProfileID, m.h.ChatID, attachment, list))
}

func TestChatCapabilities(t *testing.T) {
	a := require.New(t)
	x, y, cut := connected(t)
	a.Zero(x.capabilities(t, ""))
	a.Zero(y.capabilities(t, ""))
	_, err := x.c.Capabilities(x.h.ProfileID, x.h.ChatID, "unrelated")
	a.ErrorIs(err, client.ErrChat)
	_, err = x.c.Capabilities(y.h.ProfileID, x.h.ChatID, "")
	a.ErrorIs(err, client.ErrSelection)
	// The following message is an ordering barrier for each advertisement.
	x.advertise(t, "", []client.Capability{})
	a.NoError(x.command("send", ""))
	y.next(t, "message")
	a.Equal(client.Capabilities{Remote: []client.Capability{}, RemoteSpent: true}, y.capabilities(t, ""))
	y.advertise(t, "", []client.Capability{{Identifier: "org.example.unknown", Versions: []uint16{3}}})
	a.NoError(y.command("send", ""))
	x.next(t, "message")
	v := x.capabilities(t, "")
	a.NotNil(v.Local)
	a.Empty(v.Local)
	a.Equal(y.capabilities(t, "").Local, v.Remote)
	a.Equal(map[string]uint16{}, v.Selected)
	cut()
	x.next(t, "closed")
	_, err = x.c.Capabilities(x.h.ProfileID, x.h.ChatID, "")
	a.ErrorIs(err, client.ErrChat)
}

func TestPairedCapabilities(t *testing.T) {
	a := require.New(t)
	// Allow stable rediscovery if the dialer outruns the listener
	// and the latter waits out the original 30-second pool.
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	relay := clienttest.NewWorkflowRelay(t)
	address, _ := relay.Deployment()
	b, bus := endpoint(t, ctx, client.Bus)
	d, daemon := endpoint(t, ctx, client.Daemon)
	x, y := managedChat{c: b, ui: bus}, managedChat{c: d, ui: daemon}
	pairTCP(t, &x, &y)
	prepare := func(m managedChat) bool {
		t.Helper()
		relay.Enroll(t, ctx, m.c)
		info, err := m.c.SetRoute(client.Route{
			ProfileID: m.h.ProfileID, ContactID: m.h.ContactID, Service: "relay",
			Address: address, Installation: "01000000000000000000000000000000",
		})
		a.NoError(err)
		a.NoError(m.c.SetSignedMessages(m.h.ProfileID, true))
		return info.Listen
	}
	listen := prepare(x)
	a.NotEqual(listen, prepare(y))
	if !listen {
		x, y = y, x
	}
	for _, m := range []*managedChat{&x, &y} {
		var err error
		m.h, err = m.c.StartPaired(m.h.ProfileID, m.h.ContactID, "relay", true)
		a.NoError(err)
		if m == &x {
			m.next(t, "relay_listening")
			_, err = m.c.Capabilities(m.h.ProfileID, m.h.ChatID, "")
			a.ErrorIs(err, client.ErrChat)
		}
	}
	first, other := x.next(t, "new"), y.next(t, "new")
	a.NotEmpty(first.RequestID)
	a.NoError(x.c.SetSignedMessages(x.h.ProfileID, false))
	const feature = "com.example.board"
	negotiate := func(l, r client.ChatEvent, v uint16) {
		t.Helper()
		a.Zero(x.capabilities(t, l.RequestID))
		a.Zero(y.capabilities(t, r.RequestID))
		ours := []client.Capability{{Identifier: feature, Versions: []uint16{1, v, 9}}}
		theirs := []client.Capability{{Identifier: feature, Versions: []uint16{1, v, 12}},
			{Identifier: "org.example.board", Versions: []uint16{1}}}
		x.advertise(t, l.RequestID, ours)
		a.NoError(x.command("send_paired", l.RequestID))
		y.next(t, "message")
		a.Nil(y.capabilities(t, r.RequestID).Selected)
		y.advertise(t, r.RequestID, theirs)
		a.NoError(y.command("send_paired", r.RequestID))
		a.NoError(x.next(t, "message").SignedMessage().Verify())
		want := client.Capabilities{Local: ours, Remote: theirs, RemoteSpent: true,
			Selected: map[string]uint16{feature: v}}
		got := x.capabilities(t, l.RequestID)
		a.Equal(want, got)
		a.Equal(want.Selected, y.capabilities(t, r.RequestID).Selected)
		// Availability belongs to the application. Changes to a local
		// snapshot cannot alter support, authorization or the next copy.
		got.Local[0].Versions[0]++
		got.Remote[0].Versions[0]++
		got.Remote[1].Identifier = ""
		delete(got.Selected, feature)
		a.Equal(want, x.capabilities(t, l.RequestID))
	}
	negotiate(first, other, 3)
	relay.DropChat(t)
	x.next(t, "reconnecting")
	y.next(t, "reconnecting")
	next, remote := x.next(t, "continued"), y.next(t, "continued")
	a.Equal(first.SessionID, next.SessionID)
	a.NotEqual(first.RequestID, next.RequestID)
	for _, stale := range []string{"", first.RequestID, next.SessionID, remote.RequestID} {
		v, err := x.c.Capabilities(x.h.ProfileID, x.h.ChatID, stale)
		a.ErrorIs(err, client.ErrChat)
		a.Zero(v)
	}
	a.ErrorIs(x.command("send_paired", first.RequestID), client.ErrChat)
	negotiate(next, remote, 5)
	a.NoError(x.command("close", ""))
	_, err := x.c.Capabilities(x.h.ProfileID, x.h.ChatID, next.RequestID)
	a.ErrorIs(err, client.ErrChat)
}
