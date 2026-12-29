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

func TestV3PayloadSchemas(t *testing.T) {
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

func TestV3Envelopes(t *testing.T) {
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
