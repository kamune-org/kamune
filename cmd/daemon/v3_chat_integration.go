//go:build kamune_v3_integration

package main

import "github.com/kamune-org/kamune/pkg/client"

type v3RevokeParams struct {
	ProfileID string `json:"profile_id"`
	ContactID string `json:"contact_id"`
}

type v3RevokeAnswer struct {
	ProfileID string `json:"profile_id"`
	RequestID string `json:"request_id"`
	Accepted  bool   `json:"accepted"`
}

func (v *v3Daemon) chatCommand(cmd Command) {
	parse := func(fields map[string]any) bool {
		if v3Fields(cmd.Params, fields) && len(fields) == 0 {
			return true
		}
		v.d.emitError(cmd.ID, "invalid_params", "invalid chat parameters")
		return false
	}
	var err error
	var result any
	switch string(cmd.CMD) {
	case "open_chat":
		var r client.V3ChatRequest
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
			"relay_installation": &r.RelayInstallation,
			"address":            &r.Address, "listen": &r.Listen,
			"previous_chat_id": &r.Previous, "deny_fallback": &r.DenyFallback,
		}) {
			return
		}
		var h client.V3ChatHandle
		h, err = v.storage.StartChat(r)
		if err == nil {
			v.d.emit(EvtResponse, cmd.ID, h)
			v.watch(h)
			return
		}
	case "chat_command":
		var r client.V3ChatCommand
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "chat_id": &r.ChatID, "action": &r.Action,
			"request_id": &r.RequestID, "text": &r.Text,
		}) {
			return
		}
		err = v.storage.ChatCommand(r)
		result = MapS{"status": "ok"}
	case "revoke_pair":
		var r v3RevokeParams
		if !parse(map[string]any{
			"profile_id": &r.ProfileID, "contact_id": &r.ContactID,
		}) {
			return
		}
		result, err = v.storage.BeginRevoke(r.ProfileID, r.ContactID)
	case "confirm_revocation":
		var r v3RevokeAnswer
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
}

// Comparisons belong to the profile. Pairing and message events belong
// to one connection. Neither reader occupies the stdio command loop.
func (v *v3Daemon) watch(h client.V3ChatHandle) {
	v.mu.Lock()
	if v.watching != h.ProfileID {
		v.watching = h.ProfileID
		go func() {
			for {
				q, err := v.storage.NextFor(v.d.ctx, h.ProfileID)
				if err != nil {
					return
				}
				v.emitQuestion(q)
			}
		}()
	}
	v.mu.Unlock()
	go func() {
		for {
			e, err := v.storage.NextChat(v.d.ctx, h.ProfileID, h.ChatID)
			if err != nil {
				return
			}
			v.d.emit("chat_update", "", e)
			if e.Terminal() {
				return
			}
		}
	}()
}
