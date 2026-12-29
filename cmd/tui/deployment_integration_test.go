//go:build kamune_v3_integration && (linux || darwin || windows)

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Use only operator-visible outputs from the normal relay executable.
// Each rotation starts with a new service directory and independent key.
func privateDeployment(t *testing.T, binary string) (string, string, string) {
	t.Helper()
	a := require.New(t)
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), binary, args...).Output()
		a.NoError(err)
		return strings.TrimSpace(string(out))
	}
	key := run("-generate-access-key")
	path := filepath.Join(dir, "relay.key")
	a.NoError(os.WriteFile(path, []byte(key+"\n"), 0600))
	protectKey(t, path)
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	a.NoError(err)
	endpoint := ln.Addr().String()
	cfg := filepath.Join(dir, "relay.toml")
	text := fmt.Sprintf("[server]\nversion=3\naccess=%q\naccess_key=%q\ndata_dir=%q\n[tcp]\nenabled=true\naddress=%q\n",
		"private", key, filepath.Join(dir, "state"), endpoint)
	a.NoError(os.WriteFile(cfg, []byte(text), 0600))
	a.Empty(run("-c", cfg, "-init"))
	public := run("-c", cfg, "-public-identity")
	a.Len(public, 2648)
	output := strings.Split(run("-c", cfg, "-identity"), "\n")
	a.Len(output, 5)
	address := output[4]
	a.True(strings.HasPrefix(address, "tcp://"+endpoint+"?dp=d1-"))
	a.False(strings.Contains(public+address, key))
	t.Setenv("KAMUNE_V3_RELAY_ACCESS", "private")
	t.Setenv("KAMUNE_V3_RELAY_KEY_FILE", path)
	t.Setenv("KAMUNE_V3_RELAY_ENDPOINT", address)
	a.NoError(ln.Close())
	ctx, stop := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, binary, "-c", cfg)
	a.NoError(cmd.Start())
	t.Cleanup(func() { stop(); _ = cmd.Wait() })
	dialer := net.Dialer{Timeout: 100 * time.Millisecond}
	a.Eventually(func() bool {
		c, err := dialer.DialContext(ctx, "tcp4", endpoint)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}, 10*time.Second, 20*time.Millisecond)
	return address, public, strings.Join(output[:4], "\n")
}

func TestV3TerminalPrivateDeployment(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	binary := filepath.Join(dir, "relay.exe")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	build.Dir = "../relay"
	out, err := build.CombinedOutput()
	a.NoError(err, string(out))
	peer := buildV3Peer(t)
	installation := strings.Repeat("ab", 16)
	contact := strings.Repeat("cd", 16)
	var previous, local string
	for _, mode := range []string{"create", "reopen"} {
		t.Run(mode, func(t *testing.T) {
			a := require.New(t)
			address, public, fingerprint := privateDeployment(t, binary)
			relay, err := relayconn.LocalV3Relay()
			a.NoError(err)
			t.Cleanup(relay.Access.Close)
			ui := startTerminal(t, relay, "-mode", mode, "-db", filepath.Join(dir, "terminal"))
			ctx, stop := context.WithTimeout(t.Context(), time.Minute)
			defer stop()
			call, read, closePeer := startV3Peer(t, ctx, peer)
			defer closePeer()
			var sel params
			call("open_storage", params{"mode": mode, "path": filepath.Join(dir, "daemon")}, &sel)
			var ready client.V3Ready
			call("submit_passphrase", params{"selection_id": sel["selection_id"], "passphrase": "synthetic secret",
				"use_keychain": false, "save_to_keychain": false}, &ready)
			var h client.V3ChatHandle
			next := func(kind string) {
				t.Helper()
				var e client.V3ChatEvent
				read("chat_update", &e)
				a.Equal(h.ChatID, e.ChatID)
				a.Equal(kind, e.Kind)
			}
			confirm := func(name, id string) {
				t.Helper()
				call(name, params{"profile_id": ready.ProfileID, "request_id": id, "accepted": true}, &h)
			}
			args := installation + " " + public + " " + address + " 5"
			var q client.V3InvitationQuestion
			if mode == "create" {
				ui.line("/new")
				local = contactFromScreen(t, ui)
				ui.line("/invite " + args)
				ui.wait(fingerprint)
				ui.approve("approve")
			} else {
				ui.line("/select " + local)
				ui.wait("Verified contact selected.")
				ui.line("/replace-deployment " + args)
				a.Contains(ui.wait("Type rotate"), previous)
				ui.wait(fingerprint)
				ui.approve("rotate")
				ui.wait("Deployment replaced.")
				call("begin_deployment_replacement", client.V3DeploymentRequest{
					ProfileID: ready.ProfileID, ContactID: contact, Installation: installation,
					Address: address, Deployment: public, Expires: time.Now().Unix() + 300}, &q)
				a.Equal(previous, q.Previous)
				a.Equal(fingerprint, q.Deployment)
				confirm("confirm_deployment_replacement", q.ID)
				next("deployment_replaced")
				next("invitation_ready")
				call("chat_command", client.V3ChatCommand{ProfileID: h.ProfileID, ChatID: h.ChatID, Action: "close"}, nil)
			}
			ui.wait("Ready to share")
			ui.line("/share")
			ui.wait("Secret invitation.")
			ui.write("c")
			ui.wait("Copied.")
			link := <-ui.copied
			call("begin_invitation", params{"profile_id": ready.ProfileID, "contact_id": contact,
				"installation": installation, "address": "", "issue": false, "expires": 0,
				"pairing": "", "allow_private_peers": false, "deployment": public, "link": link}, &q)
			a.Equal(mode == "create", q.Enrolling)
			a.Equal(fingerprint, q.Deployment)
			confirm("confirm_invitation", q.ID)
			var check params
			read("verify_peer", &check)
			a.Equal(h.ChatID, check["chat_id"])
			a.Equal(q.Inviter, check["peer_fingerprint"])
			call("verify_response", params{"request_id": check["request_id"], "accepted": true}, nil)
			a.Contains(ui.wait("Type verify"), ready.OwnFingerprint)
			ui.approve("verify")
			next("new")
			ui.wait("New conversation")
			ui.line("private relay")
			next("message")
			ui.quit()
			call("shutdown", params{}, nil)
			previous = fingerprint
		})
		if t.Failed() {
			return
		}
	}
}

func contactFromScreen(t *testing.T, ui *v3Terminal) string {
	t.Helper()
	text := ui.wait("New contact")
	_, tail, ok := strings.Cut(text, "Contact ")
	require.New(t).True(ok)
	return strings.Fields(tail)[0]
}
