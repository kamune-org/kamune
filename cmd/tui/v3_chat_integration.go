//go:build kamune_v3_integration

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/kamune-org/kamune/pkg/client"
)

// The user supplies an explicit address for each direct attempt.
// Pairing never starts a listener or chooses an endpoint.
func (p prompter) openChatV3(
	c *client.V3Client, r client.V3ChatRequest,
) (client.V3ChatHandle, error) {
	h, err := c.StartChat(r)
	if err != nil {
		return h, err
	}
	verb := "Connecting to"
	if r.Listen {
		verb = "Listening on"
	}
	if r.RelayInstallation != "" {
		verb = "Contacting verified relay"
	}
	_, err = fmt.Fprintln(p.out, verb, h.Address)
	if err != nil {
		_ = c.ChatCommand(client.V3ChatCommand{
			ProfileID: h.ProfileID, ChatID: h.ChatID, Action: "close",
		})
	}
	return h, err
}

func (p prompter) nextChatV3(
	ctx context.Context, c *client.V3Client, h client.V3ChatHandle,
) (client.V3ChatEvent, error) {
	e, err := c.NextChat(ctx, h.ProfileID, h.ChatID)
	if err != nil {
		return e, err
	}
	var text string
	switch e.Kind {
	case "relay_listening":
		text = "Listening at the selected relay."
	case "new":
		text = "New conversation " + e.SessionID
	case "continued":
		text = "Continued conversation " + e.SessionID
	case "message":
		text = fmt.Sprintf("Peer %q", e.Data)
	case "pair_request":
		text = fmt.Sprintf("Permanent pairing for contact %s\n"+
			"Your fingerprint\n%s\nPeer fingerprint\n%s", e.ContactID, e.Own, e.Peer)
	case "paired":
		text = "Permanent pairing saved locally."
	case "interrupted":
		text = "Connection lost. Reconnect to continue this chat."
	case "pair_failed", "pair_canceled":
		text = "Pairing was not saved."
	default:
		text = "Connection ended (" + e.Kind + ")."
	}
	_, err = fmt.Fprintln(p.out, text)
	if err != nil && e.Kind == "pair_request" {
		_ = c.ChatCommand(client.V3ChatCommand{ProfileID: e.ProfileID,
			ChatID: e.ChatID, Action: "decline_pair", RequestID: e.RequestID})
	}
	return e, err
}

// Approval is a separate typed decision for the displayed proposal.
// A failed read, failed display or canceled prompt always declines.
func (p prompter) chatCommandV3(
	ctx context.Context, c *client.V3Client, r client.V3ChatCommand,
) error {
	if r.Action != "approve_pair" {
		return c.ChatCommand(r)
	}
	_, err := fmt.Fprint(p.out, "Type pair to approve permanent pairing: ")
	var line string
	if err == nil {
		line, err = p.readLine()
	}
	if err != nil || ctx.Err() != nil || line != "pair" {
		r.Action = "decline_pair"
	}
	return errors.Join(err, ctx.Err(), c.ChatCommand(r))
}

func (p prompter) revokeV3(
	ctx context.Context, c *client.V3Client, profile, contact string,
) error {
	q, err := c.BeginRevoke(profile, contact)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(p.out, "Revoke pairing for %s and end its chats?\n"+
		"Peer fingerprint\n%s\nType revoke to confirm: ", contact, q.Peer)
	var line string
	if err == nil {
		line, err = p.readLine()
	}
	ok := err == nil && ctx.Err() == nil && line == "revoke"
	return errors.Join(err, ctx.Err(), c.ConfirmRevoke(profile, q.ID, ok))
}
