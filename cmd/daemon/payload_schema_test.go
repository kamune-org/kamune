//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/client"
)

func TestPayloadSchemas(t *testing.T) {
	a := require.New(t)
	for _, tc := range []struct {
		file string
		body any
	}{
		{"commands/begin_invitation", client.InvitationRequest{}},
		{"commands/begin_deployment_replacement", client.DeploymentRequest{}},
		{"commands/confirm_deployment_replacement", revokeAnswer{}},
		{"commands/confirm_invitation", revokeAnswer{}},
		{"commands/share_invitation", shareParams{}},
		{"commands/resume_broker", resumeParams{}},
		{"commands/get_route", routeParams{}},
		{"commands/set_route", client.Route{}},
		{"commands/start_paired", pairedParams{}},
		{"events/route", client.RouteInfo{}},
		{"events/invitation", client.InvitationQuestion{}},
		{"events/shared_invitation", struct {
			Link string `json:"link"`
		}{}},
		{"commands/open_direct_udp", client.DirectUDPRequest{}},
		{"commands/open_chat", client.ChatRequest{}},
		{"commands/chat_command", client.ChatCommand{}},
		{"commands/revoke_pair", revokeParams{}},
		{"commands/confirm_revocation", revokeAnswer{}},
		{"events/revocation", client.RevokeQuestion{}},
		{"events/chat_handle", client.ChatHandle{}},
		{"events/chat_update", client.ChatEvent{}},
		{"commands/change_passphrase", rotateParams{}},
		{"events/passphrase_changed", client.Rotation{}},
		{"commands/get_contacts", profileParams{}},
		{"events/contacts", client.Contacts{}},
		{"commands/get_history", profileParams{}},
		{"commands/get_settings", profileParams{}},
		{"commands/set_settings", settingsParams{}},
		{"events/settings", client.Settings{}},
		{"events/history", client.History{}},
		{"events/history_warning", historyWarning{}},
		{"commands/replace_contact", client.ReplacementRequest{}},
		{"commands/confirm_replacement", replacementAnswer{}},
		{"events/replacement", client.ReplacementQuestion{}},
		{"commands/open_storage", openParams{}},
		{"commands/submit_passphrase", submitParams{}},
		{"events/storage_selection", selectionData{}},
		{"events/ready", client.Ready{}},
		{"commands/verify_response", peerAnswer{}},
		{"events/verify_peer", peerQuestion{}},
	} {
		b, err := os.ReadFile("schema/" + tc.file + ".schema.json")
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

func TestEnvelopes(t *testing.T) {
	a := require.New(t)
	check := func(name, field string, expected []string) []string {
		t.Helper()
		raw, err := os.ReadFile("schema/" + name + "-envelope.schema.json")
		a.NoError(err)
		var envelope map[string]any
		a.NoError(json.Unmarshal(raw, &envelope))
		a.ElementsMatch(expected, requiredNames(envelope))
		a.Equal(false, envelope["additionalProperties"])
		props := asMap(envelope["properties"])
		a.Equal(float64(1), asMap(props["id"])["minLength"])
		var names []string
		for _, branch := range asList(envelope["oneOf"]) {
			p := asMap(asMap(branch)["properties"])
			n := asMap(p[field])["const"].(string)
			names = append(names, n)
			if field == "cmd" {
				a.Equal("commands/"+n+".schema.json", asMap(p["params"])["$ref"])
			}
		}
		return names
	}
	cmds := check("command", "cmd", []string{"type", "id", "cmd", "params"})
	files, err := os.ReadDir("schema/commands")
	a.NoError(err)
	a.Len(cmds, len(files))
	for _, file := range files {
		a.Contains(cmds, strings.TrimSuffix(file.Name(), ".schema.json"))
	}
	a.ElementsMatch([]string{"ready", "response", "error", "verify_peer",
		"chat_update", "history_warning"}, check("event", "evt", []string{"type", "evt", "data"}))
}
