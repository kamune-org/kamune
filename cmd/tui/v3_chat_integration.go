//go:build kamune_v3_integration

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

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
	text, decline := v3EventText(e)
	_, err = fmt.Fprintln(p.out, text)
	if err != nil && decline != "" {
		_ = c.ChatCommand(client.V3ChatCommand{ProfileID: e.ProfileID,
			ChatID: e.ChatID, Action: decline, RequestID: e.RequestID})
	}
	return e, err
}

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

// Approval is a separate typed decision for the displayed proposal.
// A failed read, failed display or canceled prompt always declines.
func (p prompter) chatCommandV3(
	ctx context.Context, c *client.V3Client, r client.V3ChatCommand,
) error {
	var word, decline string
	switch r.Action {
	case "approve_pair":
		word, decline = "pair", "decline_pair"
	case "approve_recovery":
		word, decline = "recover", "decline_recovery"
	case "approve_recheck":
		word, decline = "recheck", "decline_recheck"
	case "approve_replace":
		word, decline = "replace", "decline_replace"
	default:
		return c.ChatCommand(r)
	}
	_, err := fmt.Fprintf(p.out, "Type %s to approve: ", word)
	var line string
	if err == nil {
		line, err = p.readLine()
	}
	if err != nil || ctx.Err() != nil || line != word {
		r.Action = decline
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

func (p prompter) invitationV3(
	ctx context.Context, c *client.V3Client,
	r client.V3InvitationRequest, link string,
) (client.V3ChatHandle, error) {
	q, err := c.BeginInvitation(r, link)
	if err != nil {
		return client.V3ChatHandle{}, err
	}
	action := "Join"
	if q.Issue {
		action = "Create"
	}
	_, err = fmt.Fprintf(p.out, "%s invitation for contact %s\n"+
		"Relay %s\nExpiry %s\nRelay fingerprint\n%s\n"+
		"Inviter fingerprint\n%s\n", action, q.ContactID, q.Address,
		time.Unix(q.Expires, 0).UTC().Format(time.RFC3339),
		q.Deployment, q.Inviter)
	if err == nil && q.Pairing != "" {
		_, err = fmt.Fprintln(p.out, "Pairing operation", q.Pairing)
	}
	if err == nil && q.Enrolling {
		_, err = fmt.Fprintln(p.out, "Verify all four relay sentences "+
			"independently before trusting this installation.")
	}
	if err == nil {
		_, err = fmt.Fprintln(p.out, "Type approve to proceed. "+
			"The peer will be verified separately.")
	}
	var line string
	if err == nil {
		line, err = p.readLine()
	}
	ok := err == nil && ctx.Err() == nil && line == "approve"
	h, confirm := c.ConfirmInvitation(r.ProfileID, q.ID, ok)
	if !ok && err == nil {
		err = context.Canceled
	}
	return h, errors.Join(confirm, err, ctx.Err())
}

// The caller supplies a dedicated output for the explicit share.
// No bearer is written by an ordinary status update.
func (p prompter) shareInvitationV3(
	c *client.V3Client, h client.V3ChatHandle,
) error {
	_, err := fmt.Fprintln(p.out, "The invitation is secret. "+
		"Type share to show the link.")
	if err != nil {
		return err
	}
	line, err := p.readLine()
	if err != nil {
		return err
	}
	if line != "share" {
		return context.Canceled
	}
	link, err := c.ShareInvitation(h.ProfileID, h.ChatID)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(p.out, link)
	return err
}
