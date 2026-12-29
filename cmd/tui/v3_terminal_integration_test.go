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
	"regexp"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// Drive the actual Bubble Tea input decoder and event loop. Ctrl-G supplies
// the window size and Ctrl-L captures a frame on the UI goroutine.
type v3Terminal struct {
	t      *testing.T
	in     *io.PipeWriter
	frames chan string
	copied chan string
	done   chan error
}

func startTerminal(t *testing.T, relay relayconn.V3TestClient, args ...string) *v3Terminal {
	t.Helper()
	reader, writer := io.Pipe()
	ui := &v3Terminal{t, writer, make(chan string, 1), make(chan string, 1), make(chan error, 1)}
	filter := tea.WithFilter(func(model tea.Model, msg tea.Msg) tea.Msg {
		if k, ok := msg.(tea.KeyMsg); ok {
			switch k.Type {
			case tea.KeyCtrlG:
				model.(*v3Screen).copyLink = func(link string) error {
					ui.copied <- link
					return nil
				}
				return tea.WindowSizeMsg{Width: 80, Height: 32}
			case tea.KeyCtrlL:
				ui.frames <- model.View()
				return nil
			}
		}
		return msg
	})
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	context.AfterFunc(ctx, func() { _ = reader.Close() })
	go func() {
		defer close(ui.done)
		defer func() { _ = reader.Close() }()
		p := scripted(&bytes.Buffer{}, []string{"synthetic password", "synthetic password"}, nil)
		ui.done <- runV3Terminal(ctx, args, p, reader, relay, tea.WithoutSignalHandler(), filter)
	}()
	t.Cleanup(func() { stop(); _ = writer.Close(); <-ui.done })
	ui.write("\x07")
	ui.wait("Choose /new")
	return ui
}

func (u *v3Terminal) write(s string) {
	u.t.Helper()
	_, err := io.WriteString(u.in, s)
	if err != nil {
		u.t.Fatalf("terminal stopped: %v, %v", err, <-u.done)
	}
}

func (u *v3Terminal) line(s string) {
	u.t.Helper()
	u.write(s + "\r")
}

func (u *v3Terminal) wait(text string) string {
	u.t.Helper()
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	var frame string
	for {
		u.write("\x0c")
		select {
		case frame = <-u.frames:
			if strings.Contains(frame, text) {
				return frame
			}
		case err := <-u.done:
			u.t.Fatalf("terminal stopped waiting for %q: %v", text, err)
		case <-timeout.C:
			if strings.Contains(frame, "kamune://") {
				frame = "[invitation hidden]"
			}
			u.t.Fatalf("waiting for %q, last view %q", text, frame)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (u *v3Terminal) approve(word string) {
	u.t.Helper()
	frame := u.wait("Type " + word + " ")
	match := regexp.MustCompile("Type (" + word + " [a-f0-9]{6}) to approve").FindStringSubmatch(frame)
	require.New(u.t).Len(match, 2)
	u.line(match[1])
}

func (u *v3Terminal) quit() {
	u.t.Helper()
	u.line("/quit")
	_ = u.in.Close()
	require.New(u.t).NoError(<-u.done)
}

type params = map[string]any

func buildV3Peer(t *testing.T) string {
	t.Helper()
	a := require.New(t)
	binary := filepath.Join(t.TempDir(), "peer.test.exe")
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-o", binary, "-tags", "kamune_v3_integration", ".")
	build.Dir = "../daemon"
	out, err := build.CombinedOutput()
	a.NoError(err, string(out))
	return binary
}

func startV3Peer(t *testing.T, ctx context.Context, binary string) (
	func(string, any, any), func(string, any), func(),
) {
	t.Helper()
	a := require.New(t)
	ctx, stop := context.WithCancel(ctx)
	peer := exec.CommandContext(ctx, binary, "-test.run=^TestV3DaemonProcess$")
	peer.Env = append(os.Environ(), "KAMUNE_V3_DAEMON_PROCESS=1")
	peer.Stderr = os.Stderr
	in, err := peer.StdinPipe()
	a.NoError(err)
	stream, err := peer.StdoutPipe()
	a.NoError(err)
	a.NoError(peer.Start())
	closePeer := func() {
		defer stop()
		_ = in.Close()
		if t.Failed() {
			stop()
			_ = peer.Wait()
			return
		}
		_, _ = io.Copy(io.Discard, stream)
		a.NoError(peer.Wait())
	}
	type event struct {
		Evt  string
		Data json.RawMessage
	}
	dec, enc := json.NewDecoder(stream), json.NewEncoder(in)
	pending := map[string][]json.RawMessage{}
	read := func(kind string, dst any) {
		t.Helper()
		for len(pending[kind]) == 0 {
			var e event
			a.NoError(dec.Decode(&e), "waiting for %s", kind)
			a.NotEqual("error", e.Evt, string(e.Data))
			pending[e.Evt] = append(pending[e.Evt], e.Data)
		}
		if dst != nil {
			a.NoError(json.Unmarshal(pending[kind][0], dst))
		}
		pending[kind] = pending[kind][1:]
	}
	call := func(name string, args any, dst any) {
		t.Helper()
		a.NoError(enc.Encode(params{"type": "cmd", "id": "test", "cmd": name, "params": args}))
		if name == "open_storage" && args.(params)["mode"] == "incognito" || name == "submit_passphrase" {
			read("ready", dst)
		} else {
			read("response", dst)
		}
	}
	return call, read, closePeer
}

// The peer has only the v3 stdio contract. Use a real TCP carrier and
// interrupt it outside both processes.
func TestV3TerminalDaemon(t *testing.T) {
	a := require.New(t)
	binary := buildV3Peer(t)
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	t.Setenv("KAMUNE_V3_RELAY_ACCESS", "public")
	t.Setenv("KAMUNE_V3_RELAY_ENDPOINT", "")
	t.Setenv("KAMUNE_V3_RELAY_KEY_FILE", "")
	call, read, closePeer := startV3Peer(t, ctx, binary)
	defer closePeer()
	var ready client.V3Ready
	call("open_storage", params{"mode": "incognito", "path": ""}, &ready)
	var h client.V3ChatHandle
	open := func(address, previous, purpose string) {
		t.Helper()
		call("open_chat", client.V3ChatRequest{ProfileID: ready.ProfileID, ContactID: strings.Repeat("0b", 16), Address: address,
			Listen: previous != "", Previous: previous, Pairing: purpose, DenyFallback: true}, &h)
	}
	compare := func() string {
		t.Helper()
		var q params
		read("verify_peer", &q)
		a.Equal(h.ChatID, q["chat_id"])
		a.Equal(ready.OwnFingerprint, q["own_fingerprint"])
		call("verify_response", params{"request_id": q["request_id"], "accepted": true}, nil)
		return q["peer_fingerprint"].(string)
	}
	next := func(kind string) client.V3ChatEvent {
		t.Helper()
		var e client.V3ChatEvent
		read("chat_update", &e)
		a.Equal(h.ChatID, e.ChatID)
		a.Equal(kind, e.Kind)
		return e
	}
	command := func(action, id, text string) {
		t.Helper()
		call("chat_command", client.V3ChatCommand{ProfileID: h.ProfileID, ChatID: h.ChatID, Action: action, RequestID: id, Text: text}, nil)
	}

	access := relayleg.PublicAccess()
	t.Cleanup(access.Close)
	relay := relayconn.V3TestClient{Access: access}
	path := filepath.Join(t.TempDir(), "profile")
	ui := startTerminal(t, relay, "-mode", "create", "-db", path)
	ui.line("/new")
	contact := regexp.MustCompile("[a-f0-9]{32}").FindString(ui.wait("New contact"))
	a.NotEmpty(contact)
	listen := func(purpose string) string {
		t.Helper()
		ui.line("/listen 127.0.0.1:0" + purpose)
		addr := regexp.MustCompile(`127\.0\.0\.1:[0-9]+`).FindString(ui.wait("Listening on"))
		a.NotEmpty(addr)
		return addr
	}
	address, cut := clienttest.Forward(t, ctx, listen(""))
	open(address, "", "")
	own := compare()
	view := ui.wait("Type verify")
	a.Contains(view, "Your fingerprint\n"+own)
	a.Contains(view, "Peer fingerprint\n"+ready.OwnFingerprint)
	ui.approve("verify")
	session := next("new").SessionID
	ui.wait("New conversation " + session)
	pair := func(action, word string) {
		t.Helper()
		ui.line(action)
		ui.approve(word)
		command("approve_"+word, next(word+"_request").RequestID, "")
		a.True(next("paired").Paired)
		ui.wait("Permanent pairing saved locally.")
	}
	pair("/pair", "pair")
	ui.line("before reconnect")
	a.Equal("before reconnect", string(next("message").Data))
	cut()
	next("interrupted")
	ui.wait("Connection lost")
	open("127.0.0.1:0", h.ChatID, "")
	ui.line("/reconnect dial " + h.Address)
	ui.approve("verify")
	a.Equal(own, compare())
	a.Equal(session, next("continued").SessionID)
	ui.wait("Continued conversation " + session)
	command("send", "", "after reconnect")
	ui.wait(`Peer "after reconnect"`)
	ui.line("/close")
	next("closed")
	ui.quit()

	ui = startTerminal(t, relay, "-mode", "reopen", "-db", path)
	ui.wait("Paired " + contact)
	ui.line("/history")
	history := ui.wait("Conversation continued")
	a.Contains(history, `You "before reconnect"`)
	a.Contains(history, `Peer "after reconnect"`)
	ui.line("/select " + contact)
	ui.line("/revoke")
	ui.approve("revoke")
	ui.wait("Pairing revoked.")
	open(listen(" recovery"), "", "recovery")
	a.Equal(own, compare())
	command("approve_recovery", next("recovery_request").RequestID, "")
	ui.approve("verify")
	ui.approve("recovery")
	fresh := next("recovery").SessionID
	a.NotEqual(session, fresh)
	ui.wait("Restricted recovery conversation " + fresh)
	pair("/replace-pair", "replace")
	ui.quit()
	next("closed")
	call("shutdown", params{}, nil)
}

func TestV3TerminalInvitation(t *testing.T) {
	a := require.New(t)
	r := clienttest.NewWorkflowRelay(t)
	address, identity := r.Deployment()
	raw, err := identity.MarshalBinary()
	a.NoError(err)
	args := strings.Repeat("01", 16) + " " + base64.StdEncoding.EncodeToString(raw)
	left := startTerminal(t, r.Client, "-mode", "incognito")
	right := startTerminal(t, r.Client, "-mode", "incognito")
	left.line("/new")
	right.line("/new")
	left.line("/invite " + args + " udp://127.0.0.1:7500 5")
	left.wait("Action unavailable")
	left.line("/invite " + args + " " + address + " 5")
	left.approve("approve")
	a.NotContains(left.wait("Ready to share"), "kamune://")
	left.line("/share")
	a.NotContains(left.wait("Secret invitation."), "kamune://")
	left.write("c")
	a.NotContains(left.wait("Copied."), "kamune://")
	link := <-left.copied
	a.True(strings.HasPrefix(link, "kamune://invite/"))
	a.False(strings.ContainsAny(link, "\r\n "))
	right.line("/join " + args)
	right.wait("[hidden]")
	right.write(link)
	a.NotContains(right.wait("[hidden]"), "kamune://")
	right.line("")
	a.NotContains(right.wait("Join relay invitation"), "kamune://")
	right.approve("approve")
	right.approve("verify")
	left.approve("verify")
	left.wait("New conversation")
	right.wait("New conversation")
	right.line("hello")
	left.wait(`Peer "hello"`)
	left.line("/pair")
	left.approve("pair")
	right.approve("pair")
	left.wait("Permanent pairing saved locally.")
	right.wait("Permanent pairing saved locally.")
	r.DropChat(t)
	left.wait("Connection lost")
	right.wait("Connection lost")
	left.line("/reconnect dial 127.0.0.1:1")
	left.wait("Action unavailable")
	left.line("/reconnect")
	left.wait("Listening at the selected relay.")
	right.line("/reconnect")
	left.wait("Continued conversation")
	right.wait("Continued conversation")
	left.line("back on relay")
	right.wait(`Peer "back on relay"`)
	left.quit()
	right.quit()
}

func TestV3TerminalPrompt(t *testing.T) {
	const answer = "verify abcdef"
	for _, tc := range []struct {
		name                  string
		input                 string
		paste, shrink, accept bool
	}{
		{"exact", answer, false, false, true},
		{"pasted", answer, true, false, false},
		{"resized", answer, false, true, false},
		{"different decision", "pair abcdef", false, false, false},
		{"stale", "verify fedcba", false, false, false},
		{"blank", "", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			m := &v3Screen{ctx: t.Context(), width: 80, height: 24, draft: answer}
			var decisions []bool
			m.ask(strings.Repeat("full comparison\n", 10), "verify", "abcdef012345", func(accept bool) (tea.Cmd, error) {
				decisions = append(decisions, accept)
				return nil, nil
			})
			a.Empty(m.draft)
			a.Contains(m.View(), answer)
			m.key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(tc.input), Paste: tc.paste})
			if tc.shrink {
				m.Update(tea.WindowSizeMsg{Width: 80, Height: 6})
				a.NotContains(m.View(), answer)
				m.key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(answer)})
			}
			m.key(tea.KeyMsg{Type: tea.KeyEnter})
			m.key(tea.KeyMsg{Type: tea.KeyEnter})
			a.Nil(m.question)
			a.Equal([]bool{tc.accept}, decisions)
		})
	}
}

func TestV3TerminalInput(t *testing.T) {
	a := require.New(t)
	m := &v3Screen{ctx: t.Context(), width: 80, height: 24}
	for _, chunk := range []string{"\n", "\x1b[2J", strings.Repeat("a", 8193)} {
		m.importing = &client.V3InvitationRequest{}
		for _, value := range []string{"kamune://invite/", chunk, "suffix"} {
			m.key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(value), Paste: true})
			a.NotContains(m.View(), "kamune://")
		}
		m.key(tea.KeyMsg{Type: tea.KeyEnter})
		a.Nil(m.importing)
		a.Empty(m.draft)
		a.Contains(m.View(), "input discarded")
	}
	m.handle = client.V3ChatHandle{ChatID: "new"}
	m.live = true
	m.message("Peer", "\x1b]52;c;secret\aone\ntwo")
	m.Update(v3Event{handle: client.V3ChatHandle{ChatID: "old"}, event: client.V3ChatEvent{Kind: "pair_request"}})
	m.Update(v3Sent{chat: "old", text: "late"})
	a.Nil(m.question)
	a.Contains(m.View(), `Peer "one two"`)
	a.NotContains(m.View(), "late")
	a.NotContains(m.View(), "secret")
	m.share = "kamune://invite/example"
	m.key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c"), Paste: true})
	a.Empty(m.share)
}

func TestV3TerminalStartup(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "old")
	a.NoError(os.WriteFile(path, []byte("legacy"), 0600))
	access := relayleg.PublicAccess()
	defer access.Close()
	relay := relayconn.V3TestClient{Access: access}
	p := prompter{out: io.Discard, readSecret: func() ([]byte, error) {
		t.Fatal("unexpected passphrase prompt")
		return nil, nil
	}}
	for _, args := range [][]string{
		{}, {"-no-passphrase"}, {"-mode", "create", "-db", path},
		{"-mode", "reopen", "-db", path}, {"-mode", "incognito", "-db", path},
		{"-mode", "incognito", "-change-passphrase"},
	} {
		a.Error(runV3Terminal(t.Context(), args, p, nil, relay))
	}
	data, err := os.ReadFile(path)
	a.NoError(err)
	a.Equal("legacy", string(data))
	a.Error(runV3Terminal(t.Context(), []string{"-mode", "incognito"}, p, nil, relayconn.V3TestClient{}))
	f, err := os.CreateTemp(t.TempDir(), "closed")
	a.NoError(err)
	a.NoError(f.Close())
	p.out = f
	_, err = p.secretV3("passphrase")
	a.Error(err)

	var out bytes.Buffer
	const label = "password"
	p.out = &out
	secret := []byte("synthetic")
	p.readSecret = func() ([]byte, error) {
		return secret, io.ErrUnexpectedEOF
	}
	_, err = p.secretV3(label)
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	a.Equal(label+"\n", out.String())
	a.Equal(make([]byte, len(secret)), secret)
}
