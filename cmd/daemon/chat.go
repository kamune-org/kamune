//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"errors"

	"github.com/kamune-org/kamune/pkg/client"
)

type routeParams struct {
	ProfileID string `json:"profile_id"`
	ContactID string `json:"contact_id"`
	Service   string `json:"service"`
}

type pairedParams struct {
	ProfileID    string `json:"profile_id"`
	ContactID    string `json:"contact_id"`
	Service      string `json:"service"`
	DenyFallback bool   `json:"deny_fallback"`
}

type revokeParams struct {
	ProfileID string `json:"profile_id"`
	ContactID string `json:"contact_id"`
}

type revokeAnswer struct {
	ProfileID string `json:"profile_id"`
	RequestID string `json:"request_id"`
	Accepted  bool   `json:"accepted"`
}

type shareParams struct {
	ProfileID string `json:"profile_id"`
	ChatID    string `json:"chat_id"`
}

type resumeParams struct {
	ProfileID    string `json:"profile_id"`
	Previous     string `json:"previous_chat_id"`
	DenyFallback bool   `json:"deny_fallback"`
}

func (v *dispatcher) chatCommand(cmd Command) {
	parse := func(fields map[string]any) bool {
		if decodeFields(cmd.Params, fields) && len(fields) == 0 {
			return true
		}
		v.d.emitError(cmd.ID, "invalid_params", "invalid chat parameters")
		return false
	}
	var err error
	var result any
	switch string(cmd.CMD) {
	case "get_route":
		var r routeParams
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
			"service": &r.Service,
		}) {
			return
		}
		result, err = v.storage.Route(r.ProfileID, r.ContactID, r.Service)
	case "set_route":
		var r client.Route
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
			"service": &r.Service, "address": &r.Address,
			"installation": &r.Installation, "allow_private_peers": &r.AllowPrivatePeers,
		}) {
			return
		}
		result, err = v.storage.SetRoute(r)
	case "start_paired":
		var r pairedParams
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
			"service": &r.Service, "deny_fallback": &r.DenyFallback,
		}) {
			return
		}
		result, err = v.storage.StartPaired(
			r.ProfileID, r.ContactID, r.Service, r.DenyFallback,
		)
	case "begin_deployment_replacement":
		var r client.DeploymentRequest
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
			"installation": &r.Installation, "deployment": &r.Deployment,
			"address": &r.Address, "expires": &r.Expires,
			"allow_private_peers": &r.AllowPrivatePeers,
		}) {
			return
		}
		result, err = v.storage.BeginDeploymentReplacement(r)
	case "begin_invitation":
		var r client.InvitationRequest
		var link string
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
			"installation": &r.Installation, "deployment": &r.Deployment,
			"pairing": &r.Pairing,
			"issue":   &r.Issue, "address": &r.Address, "expires": &r.Expires,
			"allow_private_peers": &r.AllowPrivatePeers, "link": &link,
		}) {
			return
		}
		result, err = v.storage.BeginInvitation(r, link)
	case "confirm_invitation", "confirm_deployment_replacement":
		var r revokeAnswer
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "request_id": &r.RequestID,
			"accepted": &r.Accepted,
		}) {
			return
		}
		confirm := v.storage.ConfirmInvitation
		if cmd.CMD == "confirm_deployment_replacement" {
			confirm = v.storage.ConfirmDeploymentReplacement
		}
		result, err = confirm(r.ProfileID, r.RequestID, r.Accepted)
		if !r.Accepted {
			result = MapS{"status": "declined"}
		}
	case "share_invitation":
		var r shareParams
		if !parse(map[string]any{"profile_id": &r.ProfileID, "chat_id": &r.ChatID}) {
			return
		}
		var link string
		link, err = v.storage.ShareInvitation(r.ProfileID, r.ChatID)
		result = MapS{"link": link}
	case "resume_broker":
		var r resumeParams
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "previous_chat_id": &r.Previous,
			"deny_fallback": &r.DenyFallback,
		}) {
			return
		}
		result, err = v.storage.ResumeBroker(r.ProfileID, r.Previous, r.DenyFallback)
	case "open_direct_udp":
		var r client.DirectUDPRequest
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
			"local_address": &r.Local, "peer_address": &r.Peer,
			"previous_chat_id": &r.Previous, "listen": &r.Listen,
		}) {
			return
		}
		result, err = v.storage.OpenDirectUDP(r)
	case "open_chat":
		var r client.ChatRequest
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
			"pairing":            &r.Pairing,
			"relay_installation": &r.RelayInstallation,
			"address":            &r.Address, "listen": &r.Listen,
			"previous_chat_id": &r.Previous, "deny_fallback": &r.DenyFallback,
		}) {
			return
		}
		result, err = v.storage.StartChat(r)
	case "chat_command":
		var r client.ChatCommand
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "chat_id": &r.ChatID, "action": &r.Action,
			"request_id": &r.RequestID, "text": &r.Text,
		}) {
			return
		}
		err = v.storage.ChatCommand(r)
		result = MapS{"status": "ok"}
		if errors.Is(err, client.ErrCancellationUnknown) {
			result, err = MapS{"status": "canceled_locally"}, nil
		}
	case "revoke_pair":
		var r revokeParams
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
		}) {
			return
		}
		result, err = v.storage.BeginRevoke(r.ProfileID, r.ContactID)
	case "confirm_revocation":
		var r revokeAnswer
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "request_id": &r.RequestID,
			"accepted": &r.Accepted,
		}) {
			return
		}
		err = v.storage.ConfirmRevoke(r.ProfileID, r.RequestID, r.Accepted)
		result = map[string]bool{"revoked": r.Accepted}
	}
	if err != nil {
		v.d.emitError(cmd.ID, "chat_failed", "check the selected chat and operation")
		return
	}
	v.d.emit(EvtResponse, cmd.ID, result)
	if h, ok := result.(client.ChatHandle); ok {
		v.watch(h)
	}
}

// Comparisons belong to the profile. Pairing and message events belong
// to one connection. Neither reader occupies the stdio command loop.
func (v *dispatcher) watch(h client.ChatHandle) {
	v.mu.Lock()
	profile := v.storage.Active()
	if v.watching != h.ProfileID {
		v.watching = h.ProfileID
		v.pumps.Go(func() {
			for {
				q, err := v.storage.NextFor(v.d.ctx, h.ProfileID)
				if err != nil {
					return
				}
				v.publish(profile, func() { v.emitQuestion(q) })
			}
		})
	}
	v.mu.Unlock()
	v.pumps.Go(func() {
		for {
			e, err := v.storage.NextChat(v.d.ctx, h.ProfileID, h.ChatID)
			if err != nil {
				return
			}
			v.publish(profile, func() { v.d.emit("chat_update", "", e) })
			if e.Terminal() {
				return
			}
		}
	})
}
