//go:build kamune_v3_integration && (darwin || linux || windows)

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/admit"
	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/internal/relayhub"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/fingerprint"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

func TestV3ComparisonSchemas(t *testing.T) {
	a := require.New(t)
	for _, tc := range []struct {
		file string
		body any
	}{
		{"commands/begin_invitation", client.V3InvitationRequest{}},
		{"commands/begin_deployment_replacement", client.V3DeploymentRequest{}},
		{"commands/confirm_deployment_replacement", v3RevokeAnswer{}},
		{"commands/confirm_invitation", v3RevokeAnswer{}},
		{"commands/share_invitation", v3ShareParams{}},
		{"commands/resume_broker", v3ResumeParams{}},
		{"commands/get_route", v3RouteParams{}},
		{"commands/set_route", client.V3Route{}},
		{"commands/start_paired", v3PairedParams{}},
		{"events/route", client.V3RouteInfo{}},
		{"events/invitation", client.V3InvitationQuestion{}},
		{"events/shared_invitation", struct {
			Link string `json:"link"`
		}{}},
		{"commands/open_direct_udp", client.V3DirectUDPRequest{}},
		{"commands/open_chat", client.V3ChatRequest{}},
		{"commands/chat_command", client.V3ChatCommand{}},
		{"commands/revoke_pair", v3RevokeParams{}},
		{"commands/confirm_revocation", v3RevokeAnswer{}},
		{"events/revocation", client.V3RevokeQuestion{}},
		{"events/chat_handle", client.V3ChatHandle{}},
		{"events/chat_update", client.V3ChatEvent{}},
		{"commands/change_passphrase", v3RotateParams{}},
		{"events/passphrase_changed", client.V3Rotation{}},
		{"commands/get_contacts", v3ProfileParams{}},
		{"events/contacts", client.V3Contacts{}},
		{"commands/get_history", v3ProfileParams{}},
		{"commands/get_settings", v3ProfileParams{}},
		{"commands/set_settings", v3SettingsParams{}},
		{"events/settings", client.V3Settings{}},
		{"events/history", client.V3History{}},
		{"events/history_warning", v3HistoryWarning{}},
		{"commands/replace_contact", client.V3ReplacementRequest{}},
		{"commands/confirm_replacement", v3ReplacementAnswer{}},
		{"events/replacement", client.V3ReplacementQuestion{}},
		{"commands/open_storage", v3OpenParams{}},
		{"commands/submit_passphrase", v3SubmitParams{}},
		{"events/storage_selection", v3SelectionData{}},
		{"events/ready", client.V3Ready{}},
		{"commands/verify_response", v3PeerAnswer{}},
		{"events/verify_peer", v3PeerQuestion{}},
	} {
		b, err := os.ReadFile("testdata/v3/" + tc.file + ".schema.json")
		a.NoError(err)
		var schema map[string]any
		a.NoError(json.Unmarshal(b, &schema))
		required := requiredNames(schema)
		sort.Strings(required)
		fields := jsonFields(tc.body)
		if tc.file == "commands/begin_invitation" {
			fields = append(fields, "link")
			sort.Strings(fields)
		}
		a.Equal(fields, propertyNames(schema))
		a.Equal(fields, required)
		a.Equal(false, schema["additionalProperties"])
	}
}

const testPassphrase = "synthetic application passphrase"

type v3App struct {
	*peer.V3TestApplication
	service *v3Daemon
	profile *client.V3Profile
	ref     peerpin.Contact
	output  *bytes.Buffer
	stop    func()
}

func newV3App(t *testing.T, relay relayconn.V3TestClient) *v3App {
	t.Helper()
	a := require.New(t)
	d := NewDaemon()
	out := new(bytes.Buffer)
	d.output = json.NewEncoder(out)
	service, err := d.v3Client(relay)
	a.NoError(err)
	v := &v3App{service: service, output: out}
	v.stop = sync.OnceFunc(func() {
		a.NoError(service.close())
	})
	t.Cleanup(v.stop)
	return v
}

func (v *v3App) command(t *testing.T, cmd CMD, params any, evt Evt, reply any) {
	t.Helper()
	a := require.New(t)
	raw, err := json.Marshal(params)
	a.NoError(err)
	line, err := json.Marshal(Command{Type: "cmd", CMD: cmd, ID: "test", Params: raw})
	a.NoError(err)
	v.service.handleLine(line)
	v.read(t, evt, "test", reply)
}

func openV3App(t *testing.T, path string, relay relayconn.V3TestClient) *v3App {
	t.Helper()
	v := newV3App(t, relay)
	var ready client.V3Ready
	if path == "" {
		v.command(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Incognito}, EvtReady, &ready)
	} else {
		var q v3SelectionData
		v.command(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Reopen, Path: path}, EvtResponse, &q)
		v.command(t, CmdSubmitPassphrase, v3SubmitParams{ID: q.ID, Passphrase: testPassphrase}, EvtReady, &ready)
	}
	v.profile = v.service.storage.Active()
	return v.contact(t, peerpin.Contact{1})
}

func (v *v3App) contact(t *testing.T, ref peerpin.Contact) *v3App {
	t.Helper()
	a := require.New(t)
	view := *v
	app, err := v.profile.ForContact(ref)
	a.NoError(err)
	a.Same(v.profile.Prompts(), app.Prompts())
	view.V3TestApplication = app
	view.ref = ref
	return &view
}

func (v *v3App) own() attest.PublicIdentity { return v.profile.Identity() }

func (v *v3App) pin(t *testing.T) attest.PublicIdentity {
	t.Helper()
	p, err := v.profile.Pinned(t.Context(), v.ref)
	require.New(t).NoError(err)
	return p
}

func (v *v3App) read(t *testing.T, evt Evt, id ID, body any) {
	t.Helper()
	a := require.New(t)
	var event struct {
		Type string
		Evt  Evt
		ID   ID
		Data json.RawMessage
	}
	a.NoError(json.Unmarshal(v.output.Bytes(), &event))
	v.output.Reset()
	a.Equal("evt", event.Type)
	a.Equal(evt, event.Evt)
	a.Equal(id, event.ID)
	dec := json.NewDecoder(bytes.NewReader(event.Data))
	dec.DisallowUnknownFields()
	a.NoError(dec.Decode(body))
}

func (v *v3App) ask(t *testing.T, ctx context.Context, other *v3App, role string, pinned bool) string {
	t.Helper()
	a := require.New(t)
	a.NoError(v.service.prompt(ctx))
	var q v3PeerQuestion
	v.read(t, EvtVerifyPeer, "", &q)
	own, err := v.own().PeerFingerprint()
	a.NoError(err)
	candidate, err := other.own().PeerFingerprint()
	a.NoError(err)
	a.Equal(fingerprint.EnglishV1(own), q.Own)
	a.Equal(fingerprint.EnglishV1(candidate), q.Peer)
	a.Len(strings.Split(q.Peer, "\n"), 4)
	a.Equal(role, q.Role)
	a.Equal(pinned, q.Pinned)
	a.Regexp("^[0-9a-f]{32}$", q.RequestID)
	a.Equal(fmt.Sprintf("%x", v.ref), q.ContactID)
	return q.RequestID
}

func (v *v3App) reply(t *testing.T, params, code string) {
	t.Helper()
	a := require.New(t)
	v.service.handleLine([]byte(fmt.Sprintf(`{"type":"cmd","cmd":"verify_response","id":"reply","params":%s}`, params)))
	var out MapS
	if code == "" {
		v.read(t, EvtResponse, "reply", &out)
		a.Equal(MapS{"status": "ok"}, out)
	} else {
		v.read(t, EvtError, "reply", &out)
		a.Equal(code, out["code"])
	}
}

func (v *v3App) answer(t *testing.T, id string, accept bool, code string) {
	t.Helper()
	v.reply(t, fmt.Sprintf(`{"request_id":%q,"accepted":%t}`, id, accept), code)
}

type v3Result struct {
	chat peer.V3TestBrokerChat
	err  error
}

func startV3(fn func() (peer.V3TestBrokerChat, error)) <-chan v3Result {
	c := make(chan v3Result, 1)
	go func() { chat, err := fn(); c <- v3Result{chat, err} }()
	return c
}

func directV3(t *testing.T, ctx context.Context, dial, listen *v3App) (<-chan v3Result, <-chan v3Result) {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp4", "127.0.0.1:0")
	require.New(t).NoError(err)
	addr := ln.Addr().String()
	left := startV3(func() (peer.V3TestBrokerChat, error) { return listen.Accept(ctx, ln.(*net.TCPListener)) })
	right := startV3(func() (peer.V3TestBrokerChat, error) { return dial.Dial(ctx, addr) })
	return right, left
}

func waitV3(t *testing.T, c <-chan v3Result) v3Result {
	t.Helper()
	select {
	case r := <-c:
		return r
	case <-time.After(8 * time.Second):
		t.Fatal("peer setup stalled")
	}
	return v3Result{}
}

func exchangeV3(t *testing.T, dial, listen <-chan v3Result) {
	t.Helper()
	a := require.New(t)
	x, y := waitV3(t, dial), waitV3(t, listen)
	a.NoError(x.err)
	a.NoError(y.err)
	a.True(x.chat.SameSession(y.chat))
	defer x.chat.Interrupt()
	defer y.chat.Interrupt()
	for _, text := range []string{"first message", "reply"} {
		a.NoError(x.chat.Send([]byte(text)))
		msg, err := y.chat.Next()
		a.NoError(err)
		a.Equal(text, string(msg.Data))
		x, y = y, x
	}
}

func TestV3DaemonDirectApproval(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client := relayconn.V3TestClient{}
	dial, listen := openV3App(t, "", client), openV3App(t, "", client)
	x, y := directV3(t, ctx, dial, listen)
	id := dial.ask(t, ctx, listen, "initiator", false)
	for _, bad := range []string{
		`{"accepted":true}`,
		`{"request_id":1,"accepted":true}`,
		`{"request_id":"ID"}`,
		`{"request_id":"ID","accepted":null}`,
		`{"request_id":"ID","accepted":false,"accepted":true}`,
		`{"request_id":"ID","request_id":"ID","accepted":true}`,
		`{"request_id":"ID","Accepted":true}`,
		`{"request_id":"ID","accepted":true,"pair":true}`,
	} {
		dial.reply(t, strings.ReplaceAll(bad, "ID", id), "invalid_params")
	}
	a.Zero(dial.pin(t))
	dial.answer(t, id, true, "")
	dial.answer(t, id, true, "verification_not_found")
	other := listen.ask(t, ctx, dial, "responder", false)
	a.NotEqual(id, other)
	listen.answer(t, id, true, "verification_not_found")
	a.Zero(listen.pin(t))
	listen.answer(t, other, true, "")
	exchangeV3(t, x, y)
	a.Equal(dial.own(), listen.pin(t))
	a.Equal(listen.own(), dial.pin(t))
}

func TestV3DaemonRefusalAndReopen(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "v3")
	a.NoError(engine.V3TestCreate(path, []byte(testPassphrase)))
	client := relayconn.V3TestClient{}
	dial, listen := openV3App(t, path, client), openV3App(t, "", client)
	x, y := directV3(t, ctx, dial, listen)
	first := dial.ask(t, ctx, listen, "initiator", false)
	dial.answer(t, first, true, "")
	id := listen.ask(t, ctx, dial, "responder", false)
	listen.answer(t, id, false, "")
	a.Error(waitV3(t, x).err)
	a.ErrorIs(waitV3(t, y).err, peerprompt.ErrRefused)
	a.Zero(listen.pin(t))
	a.Equal(listen.own(), dial.pin(t))
	local := dial.own()
	dial.stop()
	again := openV3App(t, path, client)
	a.Equal(local, again.own())
	a.Equal(listen.own(), again.pin(t))
	x, y = directV3(t, ctx, again, listen)
	id = again.ask(t, ctx, listen, "initiator", true)
	again.answer(t, first, true, "verification_not_found")
	again.answer(t, id, false, "")
	a.ErrorIs(waitV3(t, x).err, peerprompt.ErrRefused)
	a.Error(waitV3(t, y).err)
	a.Zero(listen.pin(t))
}

func TestV3DaemonCanceledComparison(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client := relayconn.V3TestClient{}
	dial, listen := openV3App(t, "", client), openV3App(t, "", client)
	first, stop := context.WithCancel(ctx)
	x, y := directV3(t, first, dial, listen)
	old := dial.ask(t, ctx, listen, "initiator", false)
	stop()
	a.Error(waitV3(t, x).err)
	a.Error(waitV3(t, y).err)
	x, y = directV3(t, ctx, dial, listen)
	current := dial.ask(t, ctx, listen, "initiator", false)
	dial.answer(t, old, true, "verification_not_found")
	a.Zero(dial.pin(t))
	dial.stop()
	dial.answer(t, current, true, "verification_not_found")
	a.Error(waitV3(t, x).err)
	a.Error(waitV3(t, y).err)
	a.Zero(listen.pin(t))
}

func TestV3DaemonRelayInvitation(t *testing.T) {
	a := require.New(t)
	ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
	defer stop()
	d, err := peercred.DeploymentFromSeeds(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	a.NoError(err)
	t.Cleanup(d.Close)
	hub, err := relayhub.New(relayhub.Limits{Sessions: 8, Queue: 8, TTLSecs: 120})
	a.NoError(err)
	t.Cleanup(hub.Close)
	access := relayleg.PublicAccess()
	t.Cleanup(access.Close)
	service, err := relayconn.NewService(hub, access, d.Relay(), 8, admit.Rate{PerSecond: 16, Burst: 16})
	a.NoError(err)
	srv := httptest.NewServer(service.WebSocket(ctx))
	t.Cleanup(srv.Close)
	addr, err := serviceaddr.Parse("ws"+strings.TrimPrefix(srv.URL, "http"), serviceaddr.Relay, serviceaddr.Manual)
	a.NoError(err)
	target := engine.V3TestRelayTarget{Address: addr, Installation: servicepin.Installation{1}, Mode: relaywire.Create}
	client := relayconn.V3TestClient{Access: access}
	dial, listen := openV3App(t, "", client), openV3App(t, "", client)
	listen = listen.contact(t, peerpin.Contact{7})
	dial = dial.contact(t, peerpin.Contact{8})
	link, incoming, err := listen.Invite(ctx, target, d.Identity(), uint64(time.Now().Unix())+60)
	a.NoError(err)
	target.Mode = relaywire.Join
	y := startV3(incoming.Wait)
	x := startV3(func() (peer.V3TestBrokerChat, error) { return dial.Redeem(ctx, target, d.Identity(), link) })
	id := dial.ask(t, ctx, listen, "initiator", false)
	a.Zero(dial.pin(t))
	dial.answer(t, id, true, "")
	id = listen.ask(t, ctx, dial, "responder", false)
	listen.answer(t, id, true, "")
	exchangeV3(t, x, y)
}

func TestV3DaemonTwoContacts(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "contacts")
	a.NoError(engine.V3TestCreate(path, []byte(testPassphrase)))
	client := relayconn.V3TestClient{}
	local := openV3App(t, path, client)
	_, err := local.ForContact(peerpin.Contact{})
	a.ErrorIs(err, peerpin.ErrChanged)
	one := local.contact(t, peerpin.Contact{5})
	two := local.contact(t, peerpin.Contact{6})
	alice, bob := openV3App(t, "", client), openV3App(t, "", client)
	connect := func(dial, listen *v3App) (peer.V3TestBrokerChat, peer.V3TestBrokerChat) {
		x, y := directV3(t, ctx, dial, listen)
		dial.answer(t, dial.ask(t, ctx, listen, "initiator", false), true, "")
		listen.answer(t, listen.ask(t, ctx, dial, "responder", false), true, "")
		l, r := waitV3(t, x), waitV3(t, y)
		a.NoError(l.err)
		a.NoError(r.err)
		a.True(l.chat.SameSession(r.chat))
		t.Cleanup(l.chat.Interrupt)
		t.Cleanup(r.chat.Interrupt)
		return l.chat, r.chat
	}
	first, _ := connect(one, alice)
	remote, second := connect(bob, two)
	a.False(first.SameSession(second))
	a.Zero(local.pin(t))
	_, err = one.SelectRevocation(ctx, bob.own())
	a.ErrorIs(err, peerpin.ErrChanged)
	revoke, err := one.SelectRevocation(ctx, alice.own())
	a.NoError(err)
	a.NoError(revoke.Revoke())
	a.Error(revoke.Revoke())
	a.ErrorIs(first.Send([]byte("revoked")), peer.ErrRetired)
	a.NoError(second.Send([]byte("still connected")))
	event, err := remote.Next()
	a.NoError(err)
	a.Equal("still connected", string(event.Data))
	local.stop()
	a.Error(second.Send([]byte("closed")))
	_, err = two.ForContact(peerpin.Contact{7})
	a.ErrorIs(err, engine.ErrV3Closed)
	next := openV3App(t, path, client)
	a.Equal(alice.own(), next.contact(t, peerpin.Contact{5}).pin(t))
	a.Equal(bob.own(), next.contact(t, peerpin.Contact{6}).pin(t))
	a.Zero(next.pin(t))
}

func TestV3DaemonStorageSwitch(t *testing.T) {
	a := require.New(t)
	v := newV3App(t, relayconn.V3TestClient{})
	dir := t.TempDir()
	path := filepath.Join(dir, "db")
	legacy := filepath.Join(dir, "legacy")
	a.NoError(os.WriteFile(legacy, []byte("legacy"), 0600))
	t.Setenv("KAMUNE_DB_PATH", legacy)
	var failure MapS
	for _, name := range []string{"", legacy} {
		v.command(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Reopen, Path: name}, EvtError, &failure)
		a.Equal("storage_open_failed", failure["code"])
	}
	v.command(t, CmdOpenStorage, map[string]any{"mode": "create", "path": path, "db_no_passphrase": true}, EvtError, &failure)
	a.Equal("invalid_params", failure["code"])
	var first, current v3SelectionData
	v.command(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Create, Path: path}, EvtResponse, &first)
	v.command(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Create, Path: path}, EvtResponse, &current)
	a.NotEqual(first.ID, current.ID)
	v.command(t, CmdSubmitPassphrase, v3SubmitParams{ID: first.ID, Passphrase: testPassphrase}, EvtError, &failure)
	a.Equal("stale_selection", failure["code"])
	_, err := os.Lstat(path)
	a.ErrorIs(err, os.ErrNotExist)
	var ready, again client.V3Ready
	v.command(t, CmdSubmitPassphrase, v3SubmitParams{ID: current.ID, Passphrase: testPassphrase}, EvtReady, &ready)
	a.NotEmpty(ready.OwnFingerprint)
	profile := v.service.storage.Active()
	missing := filepath.Join(dir, "missing")
	v.command(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Reopen, Path: missing}, EvtError, &failure)
	a.Equal("storage_missing", failure["code"])
	_, err = os.Lstat(missing)
	a.ErrorIs(err, os.ErrNotExist)
	v.command(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Reopen, Path: path}, EvtResponse, &current)
	for range 2 {
		v.command(t, CmdSubmitPassphrase, v3SubmitParams{ID: current.ID, Passphrase: "wrong"}, EvtError, &failure)
		a.Equal("wrong_passphrase", failure["code"])
		a.Same(profile, v.service.storage.Active())
	}
	v.command(t, CmdSubmitPassphrase, v3SubmitParams{ID: current.ID, Passphrase: testPassphrase}, EvtReady, &again)
	a.NotEqual(ready.ProfileID, again.ProfileID)
	a.Equal(ready.OwnFingerprint, again.OwnFingerprint)
	a.NotSame(profile.Prompts(), v.service.storage.Active().Prompts())
	v.command(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Incognito}, EvtReady, &again)
	a.NotEqual(ready.OwnFingerprint, again.OwnFingerprint)
	raw, err := os.ReadFile(legacy)
	a.NoError(err)
	a.Equal("legacy", string(raw))
}

func TestV3ReplacementRequiresSeparateApproval(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "db")
	a.NoError(engine.V3TestCreate(path, []byte(testPassphrase)))
	relay := relayconn.V3TestClient{}
	local, old, next := openV3App(t, path, relay), openV3App(t, "", relay), openV3App(t, "", relay)
	v := local.contact(t, peerpin.Contact{3})
	x, y := directV3(t, ctx, v, old)
	v.answer(t, v.ask(t, ctx, old, "initiator", false), true, "")
	old.answer(t, old.ask(t, ctx, v, "responder", false), true, "")
	left, right := waitV3(t, x), waitV3(t, y)
	a.NoError(left.err)
	a.NoError(right.err)
	defer right.chat.Interrupt()
	stale, err := v.SelectRevocation(ctx, old.own())
	a.NoError(err)
	info, err := v.profile.Ready()
	a.NoError(err)
	var busy MapS
	v.command(t, CmdChangePassphrase, v3RotateParams{ProfileID: info.ProfileID, Old: testPassphrase, New: "changed"}, EvtError, &busy)
	a.Equal("storage_busy", busy["code"])
	raw, err := next.own().MarshalBinary()
	a.NoError(err)
	r := client.V3ReplacementRequest{ProfileID: info.ProfileID, ContactID: fmt.Sprintf("%x", v.ref), Identity: base64.StdEncoding.EncodeToString(raw)}
	var prompt client.V3ReplacementQuestion
	v.command(t, "replace_contact", r, EvtResponse, &prompt)
	full, err := next.own().PeerFingerprint()
	a.NoError(err)
	a.Equal(fingerprint.EnglishV1(full), prompt.Candidate)
	a.NotEqual(prompt.Previous, prompt.Candidate)
	v.answer(t, prompt.ID, true, "verification_not_found")
	var applied map[string]bool
	v.command(t, "confirm_replacement", v3ReplacementAnswer{ID: prompt.ID}, EvtResponse, &applied)
	a.False(applied["replaced"])
	a.Equal(old.own(), v.pin(t))
	a.NoError(left.chat.Send([]byte("still live")))
	var prefs client.V3Settings
	req := v3SettingsParams{ProfileID: info.ProfileID, Settings: client.V3Settings{LocalName: "secret display name", Theme: "dark", LogLevel: "info"}}
	v.command(t, "set_settings", req, EvtResponse, &prefs)
	a.Equal(req.Settings, prefs)
	v.command(t, "replace_contact", r, EvtResponse, &prompt)
	accept := v3ReplacementAnswer{ID: prompt.ID, Accepted: true}
	v.command(t, "confirm_replacement", accept, EvtResponse, &applied)
	a.True(applied["replaced"])
	a.ErrorIs(left.chat.Send([]byte("late")), peer.ErrRetired)
	a.ErrorIs(stale.Revoke(), peerpin.ErrChanged)
	var failure MapS
	v.command(t, "confirm_replacement", accept, EvtError, &failure)
	a.Equal("replacement_failed", failure["code"])
	a.Equal(next.own(), v.pin(t))
	x, y = directV3(t, ctx, v, next)
	v.answer(t, v.ask(t, ctx, next, "initiator", true), true, "")
	next.answer(t, next.ask(t, ctx, v, "responder", false), true, "")
	exchangeV3(t, x, y)
	local.stop()
	reopened := openV3App(t, path, relay)
	a.Equal(next.own(), reopened.contact(t, v.ref).pin(t))
	reopened.command(t, "replace_contact", r, EvtError, &failure)
	reopened.command(t, "set_settings", req, EvtError, &failure)
	current, err := reopened.profile.Ready()
	a.NoError(err)
	params := v3ProfileParams{ProfileID: current.ProfileID}
	reopened.command(t, "get_settings", params, EvtResponse, &prefs)
	a.Equal(req.Settings, prefs)
	var h client.V3History
	reopened.command(t, "get_history", params, EvtResponse, &h)
	a.Len(h.Conversations, 2)
	archive, live := h.Conversations[0], h.Conversations[1]
	a.True(archive.Archived)
	a.Equal(prompt.Previous, archive.Peer)
	a.Len(archive.Messages, 1)
	a.Equal("still live", string(archive.Messages[0].Data))
	a.False(live.Archived)
	a.Equal(prompt.Candidate, live.Peer)
	a.Len(live.Messages, 2)
	a.True(live.Messages[0].Local)
	a.False(live.Messages[1].Local)
	a.NotEqual(archive.SessionID, live.SessionID)
}

func TestV3DaemonRotate(t *testing.T) {
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "db")
	a.NoError(engine.V3TestCreate(path, []byte(testPassphrase)))
	v := openV3App(t, path, relayconn.V3TestClient{})
	info, err := v.profile.Ready()
	a.NoError(err)
	// Fill the store through the actual TCP chat and daemon event path.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	remote := openV3App(t, "", relayconn.V3TestClient{})
	x, y := directV3(t, ctx, v, remote)
	v.answer(t, v.ask(t, ctx, remote, "initiator", false), true, "")
	remote.answer(t, remote.ask(t, ctx, v, "responder", false), true, "")
	left, right := waitV3(t, x), waitV3(t, y)
	a.NoError(left.err)
	a.NoError(right.err)
	defer left.chat.Interrupt()
	defer right.chat.Interrupt()
	for i := range 5 {
		data := bytes.Repeat([]byte{byte(1 + i)}, 50<<10)
		sent := make(chan error, 1)
		go func() { sent <- left.chat.Send(data) }()
		msg, err := right.chat.Next()
		a.NoError(err)
		a.NoError(<-sent)
		a.True(bytes.Equal(data, msg.Data))
	}
	left.chat.Interrupt()
	right.chat.Interrupt()
	d := v.service.d
	a.Eventually(func() bool {
		d.outputMu.Lock()
		defer d.outputMu.Unlock()
		return v.output.Len() > 0
	}, 5*time.Second, 10*time.Millisecond)
	var warning v3HistoryWarning
	v.read(t, "history_warning", "", &warning)
	a.Equal(v3HistoryWarning{ProfileID: info.ProfileID, Code: "history_full"}, warning)
	var saved client.V3History
	v.command(t, "get_history", v3ProfileParams{info.ProfileID}, EvtResponse, &saved)
	a.Equal(warning.Code, saved.Warning)
	a.Len(saved.Conversations, 1)
	a.Len(saved.Conversations[0].Messages, 3)
	params := v3RotateParams{ProfileID: info.ProfileID, Old: "wrong", New: "new test passphrase"}
	var failure MapS
	v.command(t, CmdChangePassphrase, params, EvtError, &failure)
	a.Equal("wrong_passphrase", failure["code"])
	params.Old = testPassphrase
	params.New = ""
	v.command(t, CmdChangePassphrase, params, EvtError, &failure)
	a.Equal("invalid_params", failure["code"])
	if os.PathSeparator == '\\' {
		return
	} // Native locked publication is filesystem-dependent.
	params.New = "new test passphrase"
	var changed client.V3Rotation
	v.command(t, CmdChangePassphrase, params, EvtResponse, &changed)
	a.Equal(client.V3Rotation{Changed: true, Keychain: "removed"}, changed)
	v.stop()
	v = newV3App(t, relayconn.V3TestClient{})
	var q v3SelectionData
	v.command(t, CmdOpenStorage, v3OpenParams{Mode: client.V3Reopen, Path: path}, EvtResponse, &q)
	v.command(t, CmdSubmitPassphrase, v3SubmitParams{ID: q.ID, Passphrase: testPassphrase}, EvtError, &failure)
	a.Equal("wrong_passphrase", failure["code"])
	var again client.V3Ready
	v.command(t, CmdSubmitPassphrase, v3SubmitParams{ID: q.ID, Passphrase: params.New}, EvtReady, &again)
	a.Equal(info.OwnFingerprint, again.OwnFingerprint)
	var history client.V3History
	v.command(t, "get_history", v3ProfileParams{again.ProfileID}, EvtResponse, &history)
	a.Empty(history.Warning)
	a.Equal(saved.Conversations, history.Conversations)
}

func TestV3EnglishFingerprints(t *testing.T) {
	a := require.New(t)
	v := newV3App(t, relayconn.V3TestClient{})
	clienttest.CheckFingerprints(t, func(q peerprompt.Question) {
		v.service.emitQuestion(q)
		var event v3PeerQuestion
		v.read(t, EvtVerifyPeer, "", &event)
		a.Equal(q.Own, event.Own)
		a.Equal(q.Peer, event.Peer)
	})
}
