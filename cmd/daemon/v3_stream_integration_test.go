//go:build kamune_v3_integration && (darwin || linux || windows)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// The TUI interoperability test starts a clean subprocess. No socket
// maps, transport controls, injected stores or implicit startup commands.
func TestV3DaemonProcess(t *testing.T) {
	if os.Getenv("KAMUNE_V3_DAEMON_PROCESS") != "1" {
		t.Skip("stdio subprocess only")
	}
	out := os.Stdout
	os.Stdout = os.Stderr // keep test runner output off the protocol stream
	access := relayleg.PublicAccess()
	defer access.Close()
	err := runV3Daemon(t.Context(), os.Stdin, out,
		relayconn.V3TestClient{Access: access})
	require.New(t).NoError(err)
}

type v3Stream struct {
	in     *io.PipeWriter
	out    *io.PipeReader
	read   *json.Decoder
	done   chan error
	writes chan struct{}
}

type observeV3Writes struct {
	io.WriteCloser
	writes chan struct{}
}

func (w observeV3Writes) Write(data []byte) (int, error) {
	select {
	case w.writes <- struct{}{}:
	default:
	}
	return w.WriteCloser.Write(data)
}

func startV3Stream(t *testing.T) *v3Stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	input, in := io.Pipe()
	out, output := io.Pipe()
	s := &v3Stream{in, out, json.NewDecoder(out), make(chan error, 1), make(chan struct{}, 16)}
	go func() {
		defer close(s.done)
		key := relayleg.PublicAccess()
		defer key.Close()
		s.done <- runV3Daemon(ctx, input, observeV3Writes{output, s.writes}, relayconn.V3TestClient{Access: key})
	}()
	t.Cleanup(func() {
		cancel()
		_ = in.Close()
		_ = out.Close()
		<-s.done
	})
	return s
}

func (s *v3Stream) event(t *testing.T, want Evt, id ID, dst any) {
	t.Helper()
	a := require.New(t)
	var e struct {
		Type string
		Evt  Evt
		ID   ID
		Data json.RawMessage
	}
	a.NoError(s.read.Decode(&e))
	a.Equal("evt", e.Type)
	a.Equal(want, e.Evt)
	a.Equal(id, e.ID)
	if dst != nil {
		a.NoError(json.Unmarshal(e.Data, dst))
	}
}

func (s *v3Stream) call(t *testing.T, name CMD, params any, evt Evt, reply any) {
	t.Helper()
	a := require.New(t)
	body, err := json.Marshal(params)
	a.NoError(err)
	a.NoError(json.NewEncoder(s.in).Encode(Command{"cmd", name, "txn", body}))
	s.event(t, evt, "txn", reply)
}

func TestV3StdioContract(t *testing.T) {
	a := require.New(t)
	s := startV3Stream(t)
	for _, tc := range []struct{ input, code string }{
		{"", "invalid_json"},
		{"{}", "invalid_json"},
		{"drop_direct profile chat", "invalid_json"},
		{"\xff", "invalid_json"},
		{strings.Repeat("x", maxScanTokenSize), "line_too_long"},
		{`{"type":"cmd","id":"x","id":"y","cmd":"shutdown","params":{}}`, "invalid_json"},
	} {
		_, err := io.WriteString(s.in, tc.input+"\n")
		a.NoError(err)
		var data MapS
		s.event(t, EvtError, "", &data)
		a.Equal(tc.code, data["code"])
	}
	for _, name := range []CMD{CmdSetVerificationMode, CmdGenerateRelayToken, "drop_direct"} {
		var data MapS
		s.call(t, name, MapS{}, EvtError, &data)
		a.Equal("unknown_command", data["code"])
	}
	var bad MapS
	s.call(t, CmdShutdown, MapS{"unexpected": "field"}, EvtError, &bad)
	a.Equal("invalid_params", bad["code"])
	var ready client.V3Ready
	s.call(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Incognito}, EvtReady, &ready)
	a.NotEmpty(ready.ProfileID)
	var h client.V3ChatHandle
	s.call(t, "open_chat", client.V3ChatRequest{ProfileID: ready.ProfileID,
		ContactID: strings.Repeat("09", 16), Address: "127.0.0.1:0", Listen: true}, EvtResponse, &h)
	a.NotEmpty(h.ChatID)
	var result MapS
	s.call(t, CmdShutdown, MapS{}, EvtResponse, &result)
	a.Equal("ok", result["status"])
	a.NoError(<-s.done)
	a.ErrorIs(s.read.Decode(&result), io.EOF)
}

func TestV3StdioEOFReleasesProfile(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "chat")
	old := path + ".legacy"
	a.NoError(os.WriteFile(old, []byte("legacy"), 0600))
	t.Setenv("KAMUNE_DB_PATH", old)
	var original string
	for _, mode := range []client.V3Mode{client.V3Create, client.V3Reopen} {
		s := startV3Stream(t)
		s.call(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Reopen}, EvtError, nil)
		var sel v3SelectionData
		s.call(t, CmdOpenStorage, v3OpenParams{Mode: mode, Path: path}, EvtResponse, &sel)
		var ready client.V3Ready
		s.call(t, CmdSubmitPassphrase, v3SubmitParams{ID: sel.ID, Passphrase: testPassphrase}, EvtReady, &ready)
		if original == "" {
			original = ready.OwnFingerprint
		}
		a.NotEmpty(original)
		a.Equal(original, ready.OwnFingerprint)
		a.NoError(s.in.Close())
		a.NoError(<-s.done)
	}
	raw, err := os.ReadFile(old)
	a.NoError(err)
	a.Equal("legacy", string(raw))
}

func TestV3StdioProfileBoundary(t *testing.T) {
	a := require.New(t)
	x, y := startV3Stream(t), startV3Stream(t)
	open := func(s *v3Stream, addr string, listen bool) client.V3ChatHandle {
		var p client.V3Ready
		s.call(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Incognito}, EvtReady, &p)
		var h client.V3ChatHandle
		s.call(t, "open_chat", client.V3ChatRequest{ProfileID: p.ProfileID, ContactID: strings.Repeat("1a", 16), Listen: listen, Address: addr}, EvtResponse, &h)
		return h
	}
	l := open(x, "127.0.0.1:0", true)
	d := open(y, l.Address, false)
	var q v3PeerQuestion
	y.event(t, EvtVerifyPeer, "", &q)
	a.Equal(d.ChatID, q.ChatID)
	var fresh client.V3Ready
	y.call(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Incognito}, EvtReady, &fresh)
	a.NotEqual(d.ProfileID, fresh.ProfileID)
	var refusal MapS
	y.call(t, CmdVerifyResponse, v3PeerAnswer{RequestID: q.RequestID, Accepted: true}, EvtError, &refusal)
	a.Equal("verification_not_found", refusal["code"])
	var peers client.V3Contacts
	y.call(t, "get_contacts", v3ProfileParams{fresh.ProfileID}, EvtResponse, &peers)
	a.Empty(peers.Contacts)
	var e client.V3ChatEvent
	x.event(t, "chat_update", "", &e)
	a.True(e.Terminal())
	a.NoError(y.in.Close())
	a.NoError(<-y.done)
	a.NoError(x.in.Close())
	a.NoError(<-x.done)
}

func TestV3StdioStopsOnBrokenOutput(t *testing.T) {
	a := require.New(t)
	s := startV3Stream(t)
	a.NoError(s.out.Close())
	_, err := s.in.Write([]byte("{}\n"))
	a.NoError(err)
	a.ErrorIs(<-s.done, io.ErrClosedPipe)
	_, err = s.in.Write([]byte("{}\n"))
	a.Error(err)
}

func TestV3StdioRefusesMissingAccess(t *testing.T) {
	a := require.New(t)
	out, write := io.Pipe()
	defer out.Close()
	err := runV3Daemon(t.Context(), io.NopCloser(bytes.NewReader(nil)), write, relayconn.V3TestClient{})
	a.Error(err)
}

func TestV3StdioShutdownSchema(t *testing.T) {
	a := require.New(t)
	data, err := os.ReadFile("testdata/v3/commands/shutdown.schema.json")
	a.NoError(err)
	var schema map[string]any
	a.NoError(json.Unmarshal(data, &schema))
	a.Equal("object", schema["type"])
	a.Equal(false, schema["additionalProperties"])
	a.Empty(propertyNames(schema))
	a.Empty(requiredNames(schema))
}

func TestV3StdioEOFDuringComparison(t *testing.T) {
	a := require.New(t)
	s := startV3Stream(t)
	var p client.V3Ready
	s.call(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Incognito}, EvtReady, &p)
	var h client.V3ChatHandle
	s.call(t, "open_chat", client.V3ChatRequest{ProfileID: p.ProfileID, ContactID: strings.Repeat("1a", 16), Listen: true, Address: "127.0.0.1:0"}, EvtResponse, &h)
	<-s.writes
	<-s.writes
	other := startV3Stream(t)
	var d client.V3Ready
	other.call(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Incognito}, EvtReady, &d)
	other.call(t, "open_chat", client.V3ChatRequest{ProfileID: d.ProfileID, ContactID: strings.Repeat("2a", 16), Address: h.Address}, EvtResponse, nil)
	var q v3PeerQuestion
	other.event(t, EvtVerifyPeer, "", &q)
	other.call(t, CmdVerifyResponse, v3PeerAnswer{RequestID: q.RequestID, Accepted: true}, EvtResponse, nil)
	select {
	case <-s.writes: // The responder's comparison is blocked in Write.
	case <-time.After(5 * time.Second):
		t.Fatal("no comparison")
	}
	a.NoError(s.in.Close())
	a.NoError(<-s.done)
	var end client.V3ChatEvent
	other.event(t, "chat_update", "", &end)
	a.True(end.Terminal())
	a.NoError(other.in.Close())
	a.NoError(<-other.done)
}
