//go:build kamune_v3_integration && kamune_v3_window

package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"net/http/httptest"
	"os/exec"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/kamune-org/kamune/cmd/bus/internal/window"
	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

//go:embed frontend/bindings/github.com/kamune-org/kamune/cmd/bus/internal/window/service.js
var generatedService string

// Exercise Wails dispatch with the generated method IDs without opening
// a desktop window. Use the same bundled frontend as the executable.
func TestWindow(t *testing.T) {
	a := require.New(t)
	t.Setenv("FRONTEND_DEVSERVER_URL", "")
	bundle, err := fs.Sub(assets, "frontend/dist")
	a.NoError(err)
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	_, err = windowOptions(ctx, bundle, relayconn.Client{})
	a.Error(err)
	key, err := relayleg.GenerateAccessKey()
	a.NoError(err)
	private, err := relayleg.PrivateAccess(key)
	a.NoError(err)
	t.Cleanup(private.Close)
	_, err = windowOptions(ctx, bundle, relayconn.Client{Access: private})
	a.Error(err)
	t.Setenv("KAMUNE_V3_RELAY_ACCESS", "public")
	t.Setenv("KAMUNE_V3_RELAY_ENDPOINT", "")
	t.Setenv("KAMUNE_V3_RELAY_KEY_FILE", "")
	relay, err := relayconn.LocalRelay()
	a.NoError(err)
	t.Cleanup(relay.Access.Close)
	first := clienttest.NewWorkflowRelay(t)
	secondRelay := clienttest.NewReplacementRelay(t)
	t.Setenv("FRONTEND_DEVSERVER_URL", "http://localhost:9245")
	_, err = windowOptions(ctx, bundle, relay)
	a.Error(err)
	t.Setenv("FRONTEND_DEVSERVER_URL", "")
	options, err := windowOptions(ctx, bundle, relay)
	a.NoError(err)

	application.New(options)
	page := httptest.NewRecorder()
	options.Assets.Handler.ServeHTTP(page, httptest.NewRequestWithContext(ctx, "GET", "/", nil))
	a.Equal(200, page.Code)
	a.Contains(page.Body.String(), "Bus · Kamune Chat")
	a.Contains(page.Body.String(), "Content-Security-Policy")
	a.NotContains(page.Body.String(), "theme.js")

	left, one := bindWindow(t, options)
	second, err := windowOptions(ctx, bundle, relay)
	a.NoError(err)
	right, two := bindWindow(t, second)
	open := func(call windowCall, profile, contact, addr string, listen bool) client.ChatHandle {
		h := call("OpenChat", client.ChatRequest{
			ProfileID: profile, Listen: listen, Address: addr, ContactID: contact,
		}).(client.ChatHandle)
		a.Equal(profile, h.ProfileID)
		a.NotEmpty(h.ChatID)
		return h
	}
	x := open(left, one.ProfileID, "0102030405060708090a0b0c0d0e0f10", "127.0.0.1:0", true)
	y := open(right, two.ProfileID, "10101010101010101010101010101010", x.Address, false)
	verify := func(call windowCall, h client.ChatHandle, own, other client.Ready) {
		q := call("ChatComparison", h.ProfileID, h.ChatID).(window.Comparison)
		a.Equal(h.ContactID, q.Contact)
		a.Equal(own.OwnFingerprint, q.Own)
		a.Equal(other.OwnFingerprint, q.Peer)
		call("AnswerComparison", q.ID, true)
	}
	verify(right, y, two, one)
	verify(left, x, one, two)
	next := func(call windowCall, h client.ChatHandle, kind string) client.ChatEvent {
		e := call("NextChat", h.ProfileID, h.ChatID).(client.ChatEvent)
		a.Equal(kind, e.Kind)
		return e
	}
	a.Equal(next(left, x, "new").SessionID, next(right, y, "new").SessionID)
	left("ChatCommand", client.ChatCommand{
		ProfileID: x.ProfileID, ChatID: x.ChatID, Action: "send", Text: "hello",
	})
	a.Equal("hello", string(next(right, y, "message").Data))
	left("ChatCommand", client.ChatCommand{
		ProfileID: x.ProfileID, ChatID: x.ChatID, Action: "close",
	})
	next(right, y, "closed")
	contacts := right("Contacts", y.ProfileID).(client.Contacts).Contacts
	a.Len(contacts, 1)
	a.Equal(y.ContactID, contacts[0].ContactID)
	a.Equal(one.OwnFingerprint, contacts[0].Peer)
	a.False(contacts[0].Paired)

	deployment := func(r *clienttest.Relay) (string, string) {
		address, id := r.Deployment()
		raw, err := id.MarshalBinary()
		a.NoError(err)
		return address, base64.StdEncoding.EncodeToString(raw)
	}
	address, public := deployment(first)
	req := client.InvitationRequest{
		ProfileID: one.ProfileID, ContactID: x.ContactID, Installation: strings.Repeat("11", 16),
		Address: address, Deployment: public, Issue: true, Expires: time.Now().Unix() + 120,
	}
	q := left("BeginInvitation", req, "").(client.InvitationQuestion)
	a.True(q.Enrolling)
	h := left("ConfirmInvitation", one.ProfileID, q.ID, true).(client.ChatHandle)
	next(left, h, "invitation_ready")
	address, public = deployment(secondRelay)
	review := left("BeginDeploymentReplacement", client.DeploymentRequest{
		ProfileID: req.ProfileID, ContactID: req.ContactID, Installation: req.Installation,
		Address: address, Deployment: public, Expires: req.Expires,
	}).(client.InvitationQuestion)
	a.Equal(q.Deployment, review.Previous)
	a.NotEqual(q.Deployment, review.Deployment)
	a.Equal(req.Installation, review.Installation)
	h = left("ConfirmDeploymentReplacement", one.ProfileID, review.ID, true).(client.ChatHandle)
	next(left, h, "deployment_replaced")
	next(left, h, "invitation_ready")
	copied := left("ShareInvitation", one.ProfileID, h.ChatID).(string)
	a.True(copied != "")
	scan := exec.CommandContext(ctx, "node", "frontend/tests/invitation-qr.cjs")
	scan.Stdin = strings.NewReader(copied)
	scanned, err := scan.Output()
	a.NoError(err)
	a.True(string(scanned) == copied, "scanned invitation differs from the shared link")
	redeem := func(link string) client.ChatHandle {
		t.Helper()
		join := client.InvitationRequest{
			ProfileID: two.ProfileID, ContactID: y.ContactID,
			Installation: req.Installation, Deployment: public,
		}
		question := right("BeginInvitation", join, link).(client.InvitationQuestion)
		a.Equal(one.OwnFingerprint, question.Inviter)
		a.Equal(review.Deployment, question.Deployment)
		return right("ConfirmInvitation", two.ProfileID, question.ID, true).(client.ChatHandle)
	}
	joined := redeem(string(scanned))
	verify(right, joined, two, one)
	verify(left, h, one, two)
	a.Equal(next(left, h, "new").SessionID, next(right, joined, "new").SessionID)
	again := redeem(copied)
	next(right, again, "failed")
	left("ChatCommand", client.ChatCommand{
		ProfileID: h.ProfileID, ChatID: h.ChatID, Action: "send", Text: "still connected",
	})
	a.Equal("still connected", string(next(right, joined, "message").Data))
}

type windowCall func(string, ...any) any

func bindWindow(t *testing.T, options application.Options) (windowCall, client.Ready) {
	t.Helper()
	a := require.New(t)
	a.Len(options.Services, 1)
	service := options.Services[0]
	v := service.Instance().(*window.Service)
	t.Cleanup(func() { a.NoError(v.ServiceShutdown()) })
	bindings := application.NewBindings(nil, nil)
	a.NoError(bindings.Add(service))
	calls := map[string]*application.BoundMethod{}
	pattern := regexp.MustCompile(`export function (\w+)\([^{}]*\{\s*return \$Call.ByID\((\d+)`)
	for _, m := range pattern.FindAllStringSubmatch(generatedService, -1) {
		id, err := strconv.ParseUint(m[2], 10, 32)
		a.NoError(err)
		method := bindings.GetByID(uint32(id))
		a.NotNil(method, m[1])
		a.Equal(reflect.TypeOf(v).Elem().PkgPath()+".Service."+m[1], method.FQN)
		calls[m[1]] = method
	}
	// ServiceShutdown is a lifecycle hook, never a frontend method.
	a.Len(calls, reflect.TypeOf(v).NumMethod()-1)
	for _, name := range []string{"NextComparison", "ServiceShutdown",
		"SetVerificationMode", "TestDropDirect"} {
		a.NotContains(calls, name)
	}
	call := func(name string, args ...any) any {
		t.Helper()
		a.Contains(calls, name)
		raw := make([]json.RawMessage, len(args))
		for i, arg := range args {
			data, err := json.Marshal(arg)
			a.NoError(err)
			raw[i] = data
		}
		value, err := calls[name].Call(t.Context(), raw)
		a.NoError(err)
		return value
	}
	choice := call("Select", "incognito", "").(window.Choice)
	ready := call("Submit", choice.ID, "", false, false).(client.Ready)
	a.NotEmpty(ready.OwnFingerprint)
	profile := ready.ProfileID
	a.Empty(call("Contacts", profile).(client.Contacts).Contacts)
	a.Empty(call("History", profile).(client.History).Conversations)
	return call, ready
}
