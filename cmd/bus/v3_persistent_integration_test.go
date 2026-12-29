//go:build kamune_v3_integration && (darwin || linux || windows)

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/cmd/bus/internal/window"
	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

type stdioEvent struct {
	Evt, ID string
	Data    json.RawMessage
}

type stdioPeer struct {
	t       *testing.T
	in      io.WriteCloser
	out     *json.Decoder
	pending []stdioEvent
}

type args = map[string]any

func (d *stdioPeer) read(kind string, dst any) {
	d.t.Helper()
	a := require.New(d.t)
	for {
		for i, e := range d.pending {
			if e.Evt != kind {
				continue
			}
			d.pending = append(d.pending[:i], d.pending[i+1:]...)
			if dst != nil {
				a.NoError(json.Unmarshal(e.Data, dst))
			}
			return
		}
		var e stdioEvent
		a.NoError(d.out.Decode(&e), "waiting for %s", kind)
		if kind != "error" {
			a.NotEqual("error", e.Evt, string(e.Data))
		}
		if e.Evt == "verify_peer" && kind != "verify_peer" {
			d.t.Fatal("unexpected peer comparison")
		}
		d.pending = append(d.pending, e)
	}
}

func (d *stdioPeer) call(name string, data any, kind string, dst any) {
	d.t.Helper()
	err := json.NewEncoder(d.in).Encode(args{"type": "cmd", "id": "test", "cmd": name, "params": data})
	require.New(d.t).NoError(err)
	d.read(kind, dst)
}

func stdioClient(t *testing.T, ctx context.Context, binary string, pool *clienttest.Pool) *stdioPeer {
	t.Helper()
	a := require.New(t)
	cmd := exec.CommandContext(ctx, binary)
	if pool != nil {
		cmd = exec.CommandContext(ctx, binary, "-test.run=^TestV3StdioPeer$")
		cmd.Env = append(os.Environ(), "KAMUNE_TEST_STDIO=1")
	}
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	a.NoError(err)
	out, err := cmd.StdoutPipe()
	a.NoError(err)
	a.NoError(cmd.Start())
	t.Cleanup(func() {
		_ = in.Close()
		_, _ = io.Copy(io.Discard, out)
		a.NoError(cmd.Wait())
	})
	d := &stdioPeer{t: t, in: in, out: json.NewDecoder(out)}
	if pool == nil {
		return d
	}
	local := broker.V3TestLink(t, pool.Sockets, nil)
	a.NoError(json.NewEncoder(in).Encode(local))
	var remote clienttest.Mappings
	a.NoError(d.out.Decode(&remote))
	broker.V3TestLink(t, pool.Sockets, remote)
	return d
}

func TestV3PersistentBusDaemon(t *testing.T) {
	a := require.New(t)
	binary := filepath.Join(t.TempDir(), "peer.test.exe")
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-o", binary, "-tags", "kamune_v3_integration", ".")
	build.Dir = "../daemon"
	out, err := build.CombinedOutput()
	a.NoError(err, string(out))
	// Only the socket-loss and synthetic NAT cases need test controls.
	daemon := filepath.Join(t.TempDir(), "daemon.exe")
	build = exec.CommandContext(t.Context(), "go", "build", "-o", daemon, ".")
	build.Dir = "../daemon"
	out, err = build.CombinedOutput()
	a.NoError(err, string(out))
	t.Setenv("KAMUNE_V3_RELAY_ACCESS", "public")
	t.Setenv("KAMUNE_V3_RELAY_ENDPOINT", "")
	t.Setenv("KAMUNE_V3_RELAY_KEY_FILE", "")
	for _, service := range []string{"relay", "broker", "direct", "relay-recovery", "broker-recovery"} {
		executable := binary
		if strings.HasPrefix(service, "relay") {
			executable = daemon
		}
		t.Run(service, func(t *testing.T) {
			pairedWorkflow(t, executable, service)
		})
	}
}

func pairedWorkflow(t *testing.T, binary, service string) {
	a := require.New(t)
	service, recovery := strings.CutSuffix(service, "-recovery")
	direct := service == "direct"
	if direct {
		service = "relay"
	}
	dir := t.TempDir()
	relay := clienttest.NewWorkflowRelay(t)
	address, identity := relay.Deployment()
	signer, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{12}, 32), bytes.Repeat([]byte{23}, 32))
	a.NoError(err)
	t.Cleanup(signer.Close)
	if service == "broker" {
		address, identity = "udp://localhost:7500", signer.Identity()
	}
	raw, err := identity.MarshalBinary()
	a.NoError(err)
	const pass = "synthetic persistent test passphrase"
	installation := strings.Repeat("12", 16)
	bc, dc := strings.Repeat("ab", 16), strings.Repeat("cd", 16)
	var firstID, recoveryID string
	var oldBus, oldDaemon client.V3Ready
	phases := []string{"create", "reopen"}
	if recovery && service == "broker" {
		phases = []string{"create", "decline", "reopen"}
	}
	if recovery {
		phases = append(phases, "restored")
	}
	for _, phase := range phases {
		ok := t.Run(phase, func(t *testing.T) {
			mode := "reopen"
			if phase == "create" {
				mode = "create"
			}
			a := require.New(t)
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			t.Cleanup(cancel)
			var pool *clienttest.Pool
			if service == "broker" || direct {
				pool = clienttest.NewPool(t, true)
			}
			d := stdioClient(t, ctx, binary, pool)
			if service == "broker" {
				life, stop := context.WithCancel(ctx)
				done := make(chan error, 1)
				go func() { done <- broker.V3TestServe(life, pool.Sockets[clienttest.BrokerAddress], signer.Broker()) }()
				t.Cleanup(func() { stop(); a.ErrorIs(<-done, context.Canceled) })
			}
			b, err := newV3Service(ctx, relay.Client)
			a.NoError(err)
			t.Cleanup(func() { a.NoError(b.ServiceShutdown()) })
			choice, err := b.Select(mode, filepath.Join(dir, "bus"))
			a.NoError(err)
			br, err := b.Submit(choice.ID, pass, false, false)
			a.NoError(err)
			if pool != nil {
				pool.Install(b.profiles)
			}
			var sel window.V3Choice
			d.call("open_storage", args{"mode": mode, "path": filepath.Join(dir, "daemon")}, "response", &sel)
			var dr client.V3Ready
			d.call("submit_passphrase", args{"selection_id": sel.ID, "passphrase": pass,
				"use_keychain": false, "save_to_keychain": false}, "ready", &dr)
			bp, dp := br.ProfileID, dr.ProfileID
			bRoute := client.V3Route{ProfileID: bp, ContactID: bc, Service: service, Installation: installation, Address: address}
			dRoute := bRoute
			dRoute.ProfileID, dRoute.ContactID = dp, dc
			key := args{"profile_id": dp, "contact_id": dc, "service": service}
			var bh, dh client.V3ChatHandle
			busNext := func(kind string) client.V3ChatEvent {
				t.Helper()
				e, err := b.NextChat(bp, bh.ChatID)
				a.NoError(err)
				a.Equal(bh.ChatID, e.ChatID)
				a.Equal(bc, e.ContactID)
				a.Equal(kind, e.Kind)
				return e
			}
			daemonNext := func(kind string) client.V3ChatEvent {
				t.Helper()
				var e client.V3ChatEvent
				d.read("chat_update", &e)
				a.Equal(dh.ChatID, e.ChatID)
				a.Equal(dc, e.ContactID)
				a.Equal(kind, e.Kind)
				return e
			}
			busCmd := func(action, request, text string) error {
				return b.ChatCommand(client.V3ChatCommand{ProfileID: bp, ChatID: bh.ChatID, Action: action, RequestID: request, Text: text})
			}
			daemonCmd := func(action, request, text string) {
				t.Helper()
				d.call("chat_command", client.V3ChatCommand{ProfileID: dp, ChatID: dh.ChatID, Action: action, RequestID: request, Text: text}, "response", nil)
			}
			if mode == "create" || recovery && phase != "restored" {
				purpose := ""
				if mode == "create" {
					oldBus, oldDaemon = br, dr
				} else {
					purpose = "recovery"
					a.Equal(oldDaemon.OwnFingerprint, dr.OwnFingerprint)
					a.Equal(oldBus.OwnFingerprint, br.OwnFingerprint)
				}
				if phase != "decline" {
					_, err = b.SetRoute(bRoute)
					a.Error(err)
				}
				if purpose == "recovery" && service == "broker" && phase == "reopen" {
					list, err := b.Contacts(bp)
					a.NoError(err)
					a.True(list.Contacts[0].Paired)
					a.False(list.Contacts[0].Eligible)
				}
				q, err := b.BeginInvitation(client.V3InvitationRequest{Pairing: purpose, ProfileID: bp, ContactID: bc, Installation: installation,
					Address: address, Deployment: base64.StdEncoding.EncodeToString(raw), Issue: true, Expires: time.Now().Unix() + 3600}, "")
				a.NoError(err)
				bh, err = b.ConfirmInvitation(bp, q.ID, true)
				a.NoError(err)
				busNext("invitation_ready")
				link, err := b.ShareInvitation(bp, bh.ChatID)
				a.NoError(err)
				var question client.V3InvitationQuestion
				d.call("begin_invitation", args{"pairing": purpose, "profile_id": dp, "contact_id": dc, "installation": installation, "address": "",
					"deployment": base64.StdEncoding.EncodeToString(raw), "issue": false, "expires": 0, "allow_private_peers": false, "link": link}, "response", &question)
				a.Equal(br.OwnFingerprint, question.Inviter)
				d.call("confirm_invitation", args{"profile_id": dp, "request_id": question.ID, "accepted": true}, "response", &dh)
				var comparison window.V3Comparison
				d.read("verify_peer", &comparison)
				a.Equal(br.OwnFingerprint, comparison.Peer)
				d.call("verify_response", args{"request_id": comparison.ID, "accepted": true}, "response", nil)
				if purpose == "recovery" {
					r := daemonNext("recovery_request")
					a.Equal(br.OwnFingerprint, r.Peer)
					daemonCmd("approve_recovery", r.RequestID, "")
				}
				bq, err := b.ChatComparison(bp, bh.ChatID)
				a.NoError(err)
				a.Equal(dr.OwnFingerprint, bq.Peer)
				a.NoError(b.AnswerComparison(bq.ID, true))
				if purpose == "recovery" {
					r := busNext("recovery_request")
					a.Equal(dr.OwnFingerprint, r.Peer)
					if phase == "decline" {
						a.NoError(busCmd("decline_recovery", r.RequestID, ""))
						busNext("handshake_rejected")
						daemonNext("handshake_rejected")
						return
					}
					a.NoError(busCmd("approve_recovery", r.RequestID, ""))
					l, r := busNext("recovery"), daemonNext("recovery")
					a.False(l.Paired || r.Paired)
					a.Equal(l.SessionID, r.SessionID)
					a.NotEqual(firstID, l.SessionID)
					recoveryID = l.SessionID
					_, err = b.SetRoute(bRoute)
					a.Error(err)
					_, err = b.OpenDirectUDP(client.V3DirectUDPRequest{ProfileID: bp, ContactID: bc, Local: "127.0.0.1:0", Peer: "127.0.0.1:9", Listen: true})
					a.Error(err)
					daemonCmd("replace_pair", "", "")
					x, y := busNext("replace_request"), daemonNext("replace_request")
					a.ErrorIs(busCmd("approve_pair", x.RequestID, ""), client.ErrV3Selection)
					a.NoError(busCmd("approve_replace", x.RequestID, ""))
					daemonCmd("approve_replace", y.RequestID, "")
					busNext("paired")
					daemonNext("paired")
					a.NoError(busCmd("send", "", "after recovery"))
					a.Equal("after recovery", string(daemonNext("message").Data))
					h, err := b.History(bp)
					a.NoError(err)
					a.Len(h.Conversations, 2)
					a.Equal(firstID, h.Conversations[0].SessionID)
					a.Equal(l.SessionID, h.Conversations[1].SessionID)
					_, err = b.SetRoute(bRoute)
					a.NoError(err)
					d.call("set_route", dRoute, "response", nil)
					return
				}
				firstID = busNext("new").SessionID
				a.Equal(firstID, daemonNext("new").SessionID)
				a.NoError(busCmd("send", "", "before restart"))
				a.Equal("before restart", string(daemonNext("message").Data))
				_, err = b.SetRoute(bRoute)
				a.Error(err)
				daemonCmd("pair", "", "")
				x, y := busNext("pair_request"), daemonNext("pair_request")
				a.NoError(busCmd("approve_pair", x.RequestID, ""))
				daemonCmd("approve_pair", y.RequestID, "")
				busNext("paired")
				daemonNext("paired")
				_, err = b.StartPaired(bp, bc, service, true)
				a.ErrorIs(err, client.ErrV3Selection)
				if recovery && service == "broker" {
					var q client.V3RevokeQuestion
					d.call("revoke_pair", args{"profile_id": dp, "contact_id": dc}, "response", &q)
					d.call("confirm_revocation", args{"profile_id": dp, "request_id": q.ID, "accepted": true}, "response", nil)
					return
				}
				if recovery {
					r, err := b.RevokePair(bp, bc)
					a.NoError(err)
					a.NoError(b.ConfirmRevocation(bp, r.ID, true))
					return
				}
				if direct {
					// No rendezvous grants for a dedicated UDP chat.
					return
				}
				bi, err := b.SetRoute(bRoute)
				a.NoError(err)
				var di client.V3RouteInfo
				d.call("set_route", dRoute, "response", &di)
				a.NotEqual(bi.Listen, di.Listen)
				a.NoError(busCmd("close", "", ""))
				// RFC009 §9. The relay can lose the last forwarded frame.
				// Only a received authenticated close ends the remote chat.
				var end client.V3ChatEvent
				d.read("chat_update", &end)
				a.Equal(dh.ChatID, end.ChatID)
				if service == "relay" && end.Kind == "interrupted" {
					daemonCmd("close", "", "")
				} else {
					a.Equal("closed", end.Kind)
				}
				return
			}
			a.NotEqual(oldBus.ProfileID, bp)
			a.NotEqual(oldDaemon.ProfileID, dp)
			a.Equal(oldBus.OwnFingerprint, br.OwnFingerprint)
			a.Equal(oldDaemon.OwnFingerprint, dr.OwnFingerprint)
			_, err = b.Contacts(oldBus.ProfileID)
			a.ErrorIs(err, client.ErrV3Selection)
			contacts, err := b.Contacts(bp)
			a.NoError(err)
			a.Equal([]client.V3Contact{{ContactID: bc, Peer: dr.OwnFingerprint, Paired: true, Eligible: true}}, contacts.Contacts)
			var peers client.V3Contacts
			d.call("get_contacts", args{"profile_id": dp}, "response", &peers)
			a.Equal([]client.V3Contact{{ContactID: dc, Peer: br.OwnFingerprint, Paired: true, Eligible: true}}, peers.Contacts)
			bc, dc := contacts.Contacts[0].ContactID, peers.Contacts[0].ContactID
			if direct || phase == "restored" {
				const local = "127.0.0.1:0"
				br := client.V3DirectUDPRequest{ProfileID: bp, ContactID: bc, Local: local, Peer: "127.0.0.1:9", Listen: true}
				dr := client.V3DirectUDPRequest{ProfileID: dp, ContactID: dc, Local: local}
				bh, err = b.OpenDirectUDP(br)
				a.NoError(err)
				dr.Peer = bh.Address
				d.call("open_direct_udp", dr, "response", &dh)
				x, y := busNext("new"), daemonNext("new")
				a.True(x.Paired && y.Paired)
				a.Equal(x.SessionID, y.SessionID)
				a.NotEqual(firstID, x.SessionID)
				a.NotEqual(recoveryID, x.SessionID)
				a.NoError(busCmd("send", "", "on direct UDP"))
				a.Equal("on direct UDP", string(daemonNext("message").Data))
				a.NoError(b.profiles.V3TestDropDirect(bp, bh.ChatID))
				_, err = io.WriteString(d.in, "drop_direct "+dp+" "+dh.ChatID+"\n")
				a.NoError(err)
				busNext("interrupted")
				daemonNext("interrupted")
				_, err = b.OpenChat(client.V3ChatRequest{ProfileID: bp, ContactID: bc, Address: local, Listen: true, Previous: bh.ChatID})
				a.ErrorIs(err, client.ErrV3Chat)
				dr.Listen, dr.Previous = true, dh.ChatID
				d.call("open_direct_udp", dr, "response", &dh)
				br.Listen, br.Previous, br.Peer = false, bh.ChatID, dh.Address
				bh, err = b.OpenDirectUDP(br)
				a.NoError(err)
				a.Equal(x.SessionID, busNext("continued").SessionID)
				a.Equal(y.SessionID, daemonNext("continued").SessionID)
				daemonCmd("send", "", "after switching roles")
				a.Equal("after switching roles", string(busNext("message").Data))
				h, err := b.History(bp)
				a.NoError(err)
				last := 1
				if recoveryID != "" {
					last++
					a.Len(h.Conversations, 3)
					a.Equal(recoveryID, h.Conversations[1].SessionID)
				}
				a.Len(h.Conversations, last+1)
				a.Equal(x.SessionID, h.Conversations[last].SessionID)
				a.Len(h.Conversations[last].Messages, 2)
				a.NoError(busCmd("close", "", ""))
				daemonNext("closed")
				return
			}
			bi, err := b.Route(bp, bc, service)
			a.NoError(err)
			a.Equal(bRoute, bi.Route)
			var di client.V3RouteInfo
			d.call("get_route", key, "response", &di)
			a.Equal(dRoute, di.Route)
			a.NotEqual(bi.Listen, di.Listen)
			startBus := func() {
				bh, err = b.StartPaired(bp, bc, service, true)
				a.NoError(err)
				if bi.Listen && service == "relay" {
					busNext("relay_listening")
				}
			}
			startDaemon := func() {
				key["deny_fallback"] = true
				d.call("start_paired", key, "response", &dh)
				if di.Listen && service == "relay" {
					daemonNext("relay_listening")
				}
			}
			if bi.Listen {
				startBus()
				startDaemon()
			} else {
				startDaemon()
				startBus()
			}
			x, y := busNext("new"), daemonNext("new")
			a.True(x.Paired && y.Paired)
			a.NotEqual(firstID, x.SessionID)
			a.Equal(x.SessionID, y.SessionID)
			// Saving an unchanged preference must leave retry enabled.
			_, err = b.SetRoute(bRoute)
			a.NoError(err)
			d.call("set_route", dRoute, "response", nil)
			a.NoError(busCmd("send_paired", x.RequestID, "after restart"))
			a.Equal("after restart", string(daemonNext("message").Data))
			if service == "relay" {
				relay.DropChat(t)
			} else {
				pool.Drop(t)
				_, err = io.WriteString(d.in, "\n")
				a.NoError(err)
			}
			busNext("reconnecting")
			daemonNext("reconnecting")
			bNew, dNew := busNext("continued"), daemonNext("continued")
			a.Equal(x.SessionID, bNew.SessionID)
			a.Equal(x.SessionID, dNew.SessionID)
			a.NotEqual(x.RequestID, bNew.RequestID)
			a.ErrorIs(busCmd("send_paired", x.RequestID, "late"), client.ErrV3Chat)
			a.ErrorIs(busCmd("send", "", "unscoped"), client.ErrV3Chat)
			disable := client.V3Route{ProfileID: bp, ContactID: bc, Service: service}
			_, err = b.SetRoute(disable)
			a.NoError(err)
			disable.ProfileID, disable.ContactID = dp, dc
			d.call("set_route", disable, "response", nil)
			daemonCmd("send_paired", dNew.RequestID, "after disabling")
			a.Equal("after disabling", string(busNext("message").Data))
			bhisto, err := b.History(bp)
			a.NoError(err)
			var dhisto client.V3History
			d.call("get_history", args{"profile_id": dp}, "response", &dhisto)
			for _, h := range []client.V3History{bhisto, dhisto} {
				a.Len(h.Conversations, 2)
				a.Equal(firstID, h.Conversations[0].SessionID)
				a.Equal(x.SessionID, h.Conversations[1].SessionID)
				a.Len(h.Conversations[1].Messages, 2)
				a.Greater(h.Conversations[1].Messages[1].Owner, h.Conversations[1].Messages[0].Owner)
			}
			if service == "relay" {
				relay.DropChat(t)
			} else {
				pool.Drop(t)
				_, err = io.WriteString(d.in, "\n")
				a.NoError(err)
			}
			busNext("route_disabled")
			daemonNext("route_disabled")
			_, err = b.StartPaired(bp, bc, service, true)
			a.ErrorIs(err, client.ErrV3Selection)
			_, err = b.SetRoute(bRoute)
			a.NoError(err)
			// Disable a pending registration, then immediately re-enable
			// it. The old attempt must remain canceled.
			if bi.Listen || service == "broker" {
				startBus()
				_, err = b.SetRoute(client.V3Route{
					ProfileID: bp, ContactID: bc, Service: service,
				})
				a.NoError(err)
				_, err = b.SetRoute(bRoute)
				a.NoError(err)
				busNext("route_disabled")
			} else {
				d.call("set_route", dRoute, "response", nil)
				startDaemon()
				d.call("set_route", disable, "response", nil)
				d.call("set_route", dRoute, "response", nil)
				daemonNext("route_disabled")
			}
			q, err := b.RevokePair(bp, bc)
			a.NoError(err)
			a.NoError(b.ConfirmRevocation(bp, q.ID, true))
			contacts, err = b.Contacts(bp)
			a.NoError(err)
			a.Equal([]client.V3Contact{{ContactID: bc, Peer: dr.OwnFingerprint}}, contacts.Contacts)
			_, err = b.StartPaired(bp, bc, service, true)
			a.Error(err)
		})
		if !ok {
			return
		}
	}
}
