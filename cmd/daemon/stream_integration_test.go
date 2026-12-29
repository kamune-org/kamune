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

type stream struct {
	in     *io.PipeWriter
	out    *io.PipeReader
	read   *json.Decoder
	done   chan error
	writes chan struct{}
}

type observeWrites struct {
	io.WriteCloser
	writes chan struct{}
}

func (w observeWrites) Write(data []byte) (int, error) {
	select {
	case w.writes <- struct{}{}:
	default:
	}
	return w.WriteCloser.Write(data)
}

func startStream(t *testing.T) *stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	input, in := io.Pipe()
	out, output := io.Pipe()
	s := &stream{in, out, json.NewDecoder(out), make(chan error, 1), make(chan struct{}, 16)}
	go func() {
		defer close(s.done)
		key := relayleg.PublicAccess()
		defer key.Close()
		s.done <- runDaemon(ctx, input, observeWrites{output, s.writes}, relayconn.Client{Access: key})
	}()
	t.Cleanup(func() {
		cancel()
		_ = in.Close()
		_ = out.Close()
		<-s.done
	})
	return s
}

func (s *stream) event(t *testing.T, want Evt, id ID, dst any) {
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

func (s *stream) call(t *testing.T, name CMD, params any, evt Evt, reply any) {
	t.Helper()
	a := require.New(t)
	body, err := json.Marshal(params)
	a.NoError(err)
	a.NoError(json.NewEncoder(s.in).Encode(Command{"cmd", name, "txn", body}))
	s.event(t, evt, "txn", reply)
}

func TestStdioContract(t *testing.T) {
	a := require.New(t)
	s := startStream(t)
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
	for _, name := range []CMD{"set_verification_mode", "generate_relay_token", "drop_direct"} {
		var data MapS
		s.call(t, name, MapS{}, EvtError, &data)
		a.Equal("unknown_command", data["code"])
	}
	var bad MapS
	s.call(t, CmdShutdown, MapS{"unexpected": "field"}, EvtError, &bad)
	a.Equal("invalid_params", bad["code"])
	var ready client.Ready
	s.call(t, CmdOpenStorage, openParams{Mode: client.Incognito}, EvtReady, &ready)
	a.NotEmpty(ready.ProfileID)
	var h client.ChatHandle
	s.call(t, "open_chat", client.ChatRequest{ProfileID: ready.ProfileID,
		ContactID: strings.Repeat("09", 16), Address: "127.0.0.1:0", Listen: true}, EvtResponse, &h)
	a.NotEmpty(h.ChatID)
	var result MapS
	s.call(t, CmdShutdown, MapS{}, EvtResponse, &result)
	a.Equal("ok", result["status"])
	a.NoError(<-s.done)
	a.ErrorIs(s.read.Decode(&result), io.EOF)
}

func TestStdioEOFReleasesProfile(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "chat")
	old := path + ".legacy"
	a.NoError(os.WriteFile(old, []byte("legacy"), 0600))
	t.Setenv("KAMUNE_DB_PATH", old)
	var original string
	for _, mode := range []client.Mode{client.Create, client.Reopen} {
		s := startStream(t)
		s.call(t, CmdOpenStorage, openParams{Mode: client.Reopen}, EvtError, nil)
		var sel selectionData
		s.call(t, CmdOpenStorage, openParams{Mode: mode, Path: path}, EvtResponse, &sel)
		var ready client.Ready
		s.call(t, CmdSubmitPassphrase, submitParams{ID: sel.ID, Passphrase: testPassphrase}, EvtReady, &ready)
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

func TestStdioProfileBoundary(t *testing.T) {
	a := require.New(t)
	x, y := startStream(t), startStream(t)
	open := func(s *stream, addr string, listen bool) client.ChatHandle {
		var p client.Ready
		s.call(t, CmdOpenStorage, openParams{Mode: client.Incognito}, EvtReady, &p)
		var h client.ChatHandle
		s.call(t, "open_chat", client.ChatRequest{ProfileID: p.ProfileID, ContactID: strings.Repeat("1a", 16), Listen: listen, Address: addr}, EvtResponse, &h)
		return h
	}
	l := open(x, "127.0.0.1:0", true)
	d := open(y, l.Address, false)
	var q peerQuestion
	y.event(t, EvtVerifyPeer, "", &q)
	a.Equal(d.ChatID, q.ChatID)
	var fresh client.Ready
	y.call(t, CmdOpenStorage, openParams{Mode: client.Incognito}, EvtReady, &fresh)
	a.NotEqual(d.ProfileID, fresh.ProfileID)
	var refusal MapS
	y.call(t, CmdVerifyResponse, peerAnswer{RequestID: q.RequestID, Accepted: true}, EvtError, &refusal)
	a.Equal("verification_not_found", refusal["code"])
	var peers client.Contacts
	y.call(t, "get_contacts", profileParams{fresh.ProfileID}, EvtResponse, &peers)
	a.Empty(peers.Contacts)
	var e client.ChatEvent
	x.event(t, "chat_update", "", &e)
	a.True(e.Terminal())
	a.NoError(y.in.Close())
	a.NoError(<-y.done)
	a.NoError(x.in.Close())
	a.NoError(<-x.done)
}

func TestStdioStopsOnBrokenOutput(t *testing.T) {
	a := require.New(t)
	s := startStream(t)
	a.NoError(s.out.Close())
	_, err := s.in.Write([]byte("{}\n"))
	a.NoError(err)
	a.ErrorIs(<-s.done, io.ErrClosedPipe)
	_, err = s.in.Write([]byte("{}\n"))
	a.Error(err)
}

func TestStdioRefusesMissingAccess(t *testing.T) {
	a := require.New(t)
	out, write := io.Pipe()
	defer out.Close()
	err := runDaemon(t.Context(), io.NopCloser(bytes.NewReader(nil)), write, relayconn.Client{})
	a.Error(err)
}

func TestStdioShutdownSchema(t *testing.T) {
	a := require.New(t)
	data, err := os.ReadFile("schema/commands/shutdown.schema.json")
	a.NoError(err)
	var schema map[string]any
	a.NoError(json.Unmarshal(data, &schema))
	a.Equal("object", schema["type"])
	a.Equal(false, schema["additionalProperties"])
	a.Empty(propertyNames(schema))
	a.Empty(requiredNames(schema))
}

func TestStdioEOFDuringComparison(t *testing.T) {
	a := require.New(t)
	s := startStream(t)
	var p client.Ready
	s.call(t, CmdOpenStorage, openParams{Mode: client.Incognito}, EvtReady, &p)
	var h client.ChatHandle
	s.call(t, "open_chat", client.ChatRequest{ProfileID: p.ProfileID, ContactID: strings.Repeat("1a", 16), Listen: true, Address: "127.0.0.1:0"}, EvtResponse, &h)
	<-s.writes
	<-s.writes
	other := startStream(t)
	var d client.Ready
	other.call(t, CmdOpenStorage, openParams{Mode: client.Incognito}, EvtReady, &d)
	other.call(t, "open_chat", client.ChatRequest{ProfileID: d.ProfileID, ContactID: strings.Repeat("2a", 16), Address: h.Address}, EvtResponse, nil)
	var q peerQuestion
	other.event(t, EvtVerifyPeer, "", &q)
	other.call(t, CmdVerifyResponse, peerAnswer{RequestID: q.RequestID, Accepted: true}, EvtResponse, nil)
	select {
	case <-s.writes: // The responder's comparison is blocked in Write.
	case <-time.After(5 * time.Second):
		t.Fatal("no comparison")
	}
	a.NoError(s.in.Close())
	a.NoError(<-s.done)
	var end client.ChatEvent
	other.event(t, "chat_update", "", &end)
	a.True(end.Terminal())
	a.NoError(other.in.Close())
	a.NoError(<-other.done)
}
