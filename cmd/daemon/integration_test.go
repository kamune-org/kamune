package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// buildDaemon builds the daemon into a temporary directory and returns
// the path of the binary.
func buildDaemon(t *testing.T) string {
	t.Helper()
	t.Setenv("KAMUNE_V3_RELAY_ACCESS", "public")
	t.Setenv("KAMUNE_V3_RELAY_ENDPOINT", "")
	t.Setenv("KAMUNE_V3_RELAY_KEY_FILE", "")
	a := require.New(t)
	binaryPath := filepath.Join(t.TempDir(), "kamune-daemon.exe")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binaryPath, ".")
	build.Stderr = os.Stderr
	a.NoError(build.Run(), "failed to build daemon")
	return binaryPath
}

// jsonDaemon is one daemon subprocess driven over JSON stdio.
type jsonDaemon struct {
	pending []map[string]any
	t       *testing.T
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	events  chan map[string]any
}

func startJSONDaemon(t *testing.T, binaryPath string) *jsonDaemon {
	t.Helper()
	a := require.New(t)
	cmd := exec.CommandContext(t.Context(), binaryPath)
	stdin, err := cmd.StdinPipe()
	a.NoError(err)
	stdout, err := cmd.StdoutPipe()
	a.NoError(err)
	cmd.Stderr = os.Stderr
	a.NoError(cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	events := make(chan map[string]any, 64)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			var evt map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &evt); err == nil {
				events <- evt
			}
		}
	}()
	return &jsonDaemon{t: t, cmd: cmd, stdin: stdin, events: events}
}

func (d *jsonDaemon) send(name string, params any) {
	d.t.Helper()
	data, err := json.Marshal(map[string]any{
		"type":   "cmd",
		"cmd":    name,
		"id":     name + "-id",
		"params": params,
	})
	require.New(d.t).NoError(err)
	_, err = d.stdin.Write(append(data, '\n'))
	require.New(d.t).NoError(err)
}

func (d *jsonDaemon) wait(
	name, expectedID string, timeout time.Duration,
) map[string]any {
	d.t.Helper()
	deadline := time.After(timeout)
	for {
		for i, evt := range d.pending {
			if evt["evt"] == name && (expectedID == "" || evt["id"] == expectedID) {
				d.pending = append(d.pending[:i], d.pending[i+1:]...)
				return evt
			}
		}
		select {
		case evt := <-d.events:
			if evt["evt"] == "error" && name != "error" {
				d.t.Fatalf("unexpected error while waiting for %s: %v", name, evt["data"])
			}
			d.pending = append(d.pending, evt)
		case <-deadline:
			require.New(d.t).FailNowf(
				"timeout waiting for event %s (id=%s)", name, expectedID,
			)
			return nil
		}
	}
}

func (d *jsonDaemon) waitExit(timeout time.Duration) {
	d.t.Helper()
	done := make(chan error, 1)
	go func() { done <- d.cmd.Wait() }()
	select {
	case err := <-done:
		require.New(d.t).NoError(err, "daemon exited with error")
	case <-time.After(timeout):
		require.New(d.t).FailNow("daemon did not shut down within timeout")
	}
}

func TestV3IntegrationEndToEnd(t *testing.T) {
	a := require.New(t)
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	binaryPath := buildDaemon(t)
	server := startJSONDaemon(t, binaryPath)
	client := startJSONDaemon(t, binaryPath)

	// Reject legacy storage, verification bypasses and test controls.
	old := filepath.Join(t.TempDir(), "legacy")
	a.NoError(os.WriteFile(old, []byte("old database"), 0600))
	for _, cmd := range []string{"open_storage", "set_verification_mode", "drop_direct"} {
		server.send(cmd, map[string]any{"storage_path": old, "db_no_passphrase": true})
		server.wait("error", cmd+"-id", testEventTimeout)
	}
	server.send("open_storage", MapS{"mode": "reopen", "path": old})
	server.wait("error", "open_storage-id", testEventTimeout)
	raw, err := os.ReadFile(old)
	a.NoError(err)
	a.Equal("old database", string(raw))

	data := func(d *jsonDaemon, evt, id string) map[string]any {
		t.Helper()
		return d.wait(evt, id, testEventTimeout)["data"].(map[string]any)
	}
	open := func(d *jsonDaemon) map[string]any {
		d.send("open_storage", MapS{"mode": "incognito", "path": ""})
		return data(d, "ready", "open_storage-id")
	}
	left, right := open(server), open(client)
	chat := func(d *jsonDaemon, ready map[string]any, address string, listen bool) map[string]any {
		d.send("open_chat", map[string]any{
			"profile_id": ready["profile_id"], "contact_id": strings.Repeat("ab", 16),
			"address": address, "listen": listen, "previous_chat_id": "",
			"deny_fallback": true, "pairing": "", "relay_installation": "",
		})
		return data(d, "response", "open_chat-id")
	}
	listener := chat(server, left, "127.0.0.1:0", true)
	dialer := chat(client, right, listener["address"].(string), false)
	verify := func(d *jsonDaemon, local, remote, handle map[string]any) {
		t.Helper()
		q := data(d, "verify_peer", "")
		a.Equal(handle["chat_id"], q["chat_id"])
		a.NotEmpty(q["peer_fingerprint"])
		a.Equal(local["own_fingerprint"], q["own_fingerprint"])
		a.Equal(remote["own_fingerprint"], q["peer_fingerprint"])
		reply := map[string]any{"request_id": q["request_id"], "accepted": true}
		d.send("verify_response", reply)
		d.wait("response", "verify_response-id", testEventTimeout)
		d.send("verify_response", reply)
		a.Equal("verification_not_found", data(d, "error", "verify_response-id")["code"])
	}
	verify(client, right, left, dialer)
	verify(server, left, right, listener)
	x, y := data(client, "chat_update", ""), data(server, "chat_update", "")
	a.Equal("new", x["kind"])
	a.Equal("new", y["kind"])
	a.NotEmpty(x["session_id"])
	a.Equal(x["session_id"], y["session_id"])

	const text = "Hello, integration test!"
	client.send("chat_command", map[string]any{"profile_id": right["profile_id"],
		"chat_id": dialer["chat_id"], "action": "send", "text": text, "request_id": ""})
	client.wait("response", "chat_command-id", testEventTimeout)
	got := data(server, "chat_update", "")
	a.Equal("message", got["kind"])
	a.Equal(base64.StdEncoding.EncodeToString([]byte(text)), got["data"])
	for _, d := range []*jsonDaemon{client, server} {
		d.send("shutdown", MapS{})
		d.wait("response", "shutdown-id", testEventTimeout)
		d.waitExit(testEventTimeout)
	}
}

func TestV3DaemonRequiresLocalRelayPolicy(t *testing.T) {
	a := require.New(t)
	path := buildDaemon(t)
	t.Setenv("KAMUNE_V3_RELAY_ACCESS", "")
	out, err := exec.CommandContext(t.Context(), path).Output()
	a.Error(err)
	a.Empty(out)
}

// Interrupt a pending read without closing the supervisor's input pipe.
func TestV3SignalEndsProcessWithStdinOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGTERM cannot be sent on windows")
	}
	d := startJSONDaemon(t, buildDaemon(t))
	d.send("open_storage", MapS{"mode": "incognito", "path": ""})
	d.wait("ready", "open_storage-id", testEventTimeout)
	require.New(t).NoError(d.cmd.Process.Signal(syscall.SIGTERM))
	d.waitExit(testEventTimeout)
}

func findFreePort(t *testing.T) int {
	a := require.New(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	a.NoError(err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
