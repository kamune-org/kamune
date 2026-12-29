//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"fmt"
	"time"

	"github.com/kamune-org/kamune/pkg/client"
)

func v3EventText(e client.V3ChatEvent) (string, string) {
	var text, decline string
	switch e.Kind {
	case "deployment_replaced":
		text = "Deployment replaced. Old relay and broker routes retired."
	case "invitation_ready":
		text = "Ready to share. Expires " +
			time.Unix(int64(e.Expires), 0).UTC().Format(time.RFC3339)
	case "relay_listening":
		text = "Listening at the selected relay."
	case "new":
		text = "New conversation " + e.SessionID
	case "continued":
		text = "Continued conversation " + e.SessionID
	case "message":
		text = fmt.Sprintf("Peer %q", e.Data)
	case "recovery":
		text = "Restricted recovery conversation " + e.SessionID +
			". Approve a new pairing separately to reconnect."
	case "recovery_request":
		text = "Open a separate chat without history or reconnect rights?"
		decline = "decline_recovery"
	case "recheck_request":
		text = "Lift suspension only if both devices hold the same pairing?"
		decline = "decline_recheck"
	case "replace_request":
		text = "Replace the old pairing? Old sessions lose reconnect rights."
		decline = "decline_replace"
	case "pair_request":
		text = "Permanent pairing"
		decline = "decline_pair"
	case "paired":
		text = "Permanent pairing saved locally."
	case "interrupted":
		text = "Connection lost. Reconnect to continue this chat."
	case "pair_failed", "pair_canceled":
		text = "Pairing was not saved. Use a fresh connection to try again."
	default:
		text = "Connection ended (" + e.Kind + ")."
	}
	if decline != "" {
		text += fmt.Sprintf("\nContact %s\nYour fingerprint\n%s\n"+
			"Peer fingerprint\n%s", e.ContactID, e.Own, e.Peer)
	}
	return text, decline
}
