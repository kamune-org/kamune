//go:build kamune_v3_integration && (darwin || linux || windows)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

type eventLines chan []byte

func (out eventLines) Write(line []byte) (int, error) {
	out <- bytes.Clone(line)
	return len(line), nil
}

func TestDaemonPairAndReconnect(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	var revoke []func()
	inviting := false
	relay := clienttest.NewRelay(t)
	open := func(contact string) clienttest.Adapter {
		v := newApp(t, relay.Client)
		lines := make(eventLines, 16)
		v.service.d.output = json.NewEncoder(lines)
		type event struct {
			Evt  Evt
			ID   ID
			Data json.RawMessage
		}
		var pending []event
		read := func(kind Evt, reply any) {
			t.Helper()
			for {
				for i, e := range pending {
					if e.Evt == kind {
						pending = append(pending[:i], pending[i+1:]...)
						if reply != nil {
							a.NoError(json.Unmarshal(e.Data, reply))
						}
						return
					}
				}
				select {
				case raw := <-lines:
					var e event
					a.NoError(json.Unmarshal(raw, &e))
					a.NotEqual(EvtError, e.Evt, string(raw))
					pending = append(pending, e)
				case <-ctx.Done():
					t.Fatalf("waiting for %s", kind)
				}
			}
		}
		command := func(name CMD, params any, kind Evt, reply any) {
			t.Helper()
			raw, err := json.Marshal(params)
			a.NoError(err)
			line, err := json.Marshal(Command{Type: "cmd", ID: "test", CMD: name, Params: raw})
			a.NoError(err)
			v.service.handleLine(line)
			read(kind, reply)
		}
		var ready client.Ready
		command(CmdOpenStorage, openParams{Mode: client.Incognito}, EvtReady, &ready)
		if !inviting {
			relay.Enroll(t, ctx, v.service.storage)
		}
		revoke = append(revoke, func() {
			var q client.RevokeQuestion
			command("revoke_pair", revokeParams{ready.ProfileID, contact}, EvtResponse, &q)
			a.NotEmpty(q.Peer)
			var done map[string]bool
			command("confirm_revocation", revokeAnswer{ready.ProfileID, q.ID, true}, EvtResponse, &done)
			a.True(done["revoked"])
		})
		var selected client.ChatHandle
		return clienttest.Adapter{Ready: ready, Contact: contact, Client: v.service.storage,
			Invite: func(r client.InvitationRequest, link string) client.ChatHandle {
				var q client.InvitationQuestion
				command("begin_invitation", struct {
					client.InvitationRequest
					Link string `json:"link"`
				}{r, link}, EvtResponse, &q)
				a.Equal(contact, q.ContactID)
				command("confirm_invitation", revokeAnswer{r.ProfileID, q.ID, true}, EvtResponse, &selected)
				return selected
			},
			Share: func(h client.ChatHandle) string {
				var result MapS
				command("share_invitation", shareParams{h.ProfileID, h.ChatID}, EvtResponse, &result)
				return result["link"]
			},
			Resume: func(h client.ChatHandle) client.ChatHandle {
				command("resume_broker", resumeParams{h.ProfileID, h.ChatID, true}, EvtResponse, &selected)
				return selected
			},
			Open: func(r client.ChatRequest) client.ChatHandle {
				command("open_chat", r, EvtResponse, &selected)
				return selected
			},
			Verify: func() {
				var q peerQuestion
				read(EvtVerifyPeer, &q)
				a.Equal(contact, q.ContactID)
				a.Equal(selected.ChatID, q.ChatID)
				command(CmdVerifyResponse, peerAnswer{q.RequestID, true}, EvtResponse, nil)
			},
			Command: func(cmd client.ChatCommand) { command("chat_command", cmd, EvtResponse, nil) },
			Next: func(h client.ChatHandle) client.ChatEvent {
				var e client.ChatEvent
				read("chat_update", &e)
				a.Equal(h.ChatID, e.ChatID)
				return e
			},
			History: func() client.History {
				var h client.History
				command("get_history", profileParams{ready.ProfileID}, EvtResponse, &h)
				return h
			},
		}
	}
	left, right := open("11000000000000000000000000000000"), open("22000000000000000000000000000000")
	clienttest.Exercise(t, ctx, left, right)
	relay.Exercise(t, ctx, left, right)
	for _, fn := range revoke {
		fn()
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

func TestChatCommandFields(t *testing.T) {
	v := newApp(t, relayconn.PublicRelay())
	a := require.New(t)
	for _, extra := range []string{`"text":null`, `"text":"","text":""`, `"Text":""`, `"text":"","session_id":"injected"`} {
		var failure MapS
		v.service.handleLine([]byte(`{"type":"cmd","id":"test","cmd":"chat_command","params":{"profile_id":"x","chat_id":"y","action":"pair","request_id":"",` + extra + `}}`))
		v.read(t, EvtError, "test", &failure)
		a.Equal("invalid_params", failure["code"])
	}
}

func TestRouteFields(t *testing.T) {
	v := newApp(t, relayconn.PublicRelay())
	a := require.New(t)
	var ready client.Ready
	v.command(t, CmdOpenStorage, openParams{Mode: client.Incognito}, EvtReady, &ready)
	key := map[string]any{"profile_id": ready.ProfileID, "contact_id": "01000000000000000000000000000000", "service": "broker"}
	var route client.RouteInfo
	v.command(t, "get_route", key, EvtResponse, &route)
	a.Empty(route.Route.Address)
	a.False(route.Route.AllowPrivatePeers)
	var failure MapS
	v.command(t, "set_route", key, EvtError, &failure)
	a.Equal("invalid_params", failure["code"])
	key["deny_fallback"] = true
	v.command(t, "start_paired", key, EvtError, &failure)
	a.Equal("chat_failed", failure["code"])
	for _, field := range []string{"session_id", "previous_chat_id", "allow_private_peers", "listen", "generation", "token", "address"} {
		key[field] = "unexpected"
		v.command(t, "start_paired", key, EvtError, &failure)
		a.Equal("invalid_params", failure["code"])
		delete(key, field)
	}
}

func TestExplicitPairingFields(t *testing.T) {
	v := newApp(t, relayconn.PublicRelay())
	a := require.New(t)
	var ready client.Ready
	v.command(t, CmdOpenStorage, openParams{Mode: client.Incognito}, EvtReady, &ready)
	contact := "01000000000000000000000000000000"
	var failure MapS
	for _, r := range []client.ChatRequest{
		{Pairing: "automatic"},
		{Pairing: "recovery", Previous: contact},
		{Pairing: "recheck", RelayInstallation: contact},
		{Pairing: "recovery"}, // no independently verified pin
	} {
		r.ProfileID, r.ContactID, r.Listen, r.Address = ready.ProfileID, contact, true, "127.0.0.1:0"
		v.command(t, "open_chat", r, EvtError, &failure)
		a.Equal("chat_failed", failure["code"])
	}
	udp := map[string]any{"profile_id": ready.ProfileID, "contact_id": contact, "previous_chat_id": "",
		"local_address": "127.0.0.1:0", "peer_address": "127.0.0.1:9", "listen": true}
	for _, name := range []string{"pairing", "knock_key", "deny_fallback", "generation"} {
		udp[name] = "unexpected"
		v.command(t, "open_direct_udp", udp, EvtError, &failure)
		a.Equal("invalid_params", failure["code"])
		delete(udp, name)
	}
}
