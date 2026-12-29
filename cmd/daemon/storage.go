//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"encoding/json"
	"errors"
	"sync"

	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

type v3Workers struct {
	watching string
	pumps    sync.WaitGroup
}

func (w *v3Workers) wait() { w.pumps.Wait() }

func (d *Daemon) v3Client(relay relayconn.V3Client) (*v3Daemon, error) {
	c, err := client.NewV3(d.ctx, client.Daemon, relay, v3Keys())
	if err != nil {
		return nil, err
	}
	return &v3Daemon{d: d, storage: c}, nil
}

type v3ReplacementAnswer struct {
	ID       string `json:"request_id"`
	Accepted bool   `json:"accepted"`
}

func (v *v3Daemon) applicationCommand(cmd Command) {
	switch cmd.CMD {
	case "open_direct_udp", "open_chat", "chat_command", "revoke_pair", "confirm_revocation",
		"begin_invitation", "confirm_invitation", "share_invitation",
		"begin_deployment_replacement", "confirm_deployment_replacement",
		"resume_broker", "get_route", "set_route", "start_paired":
		v.chatCommand(cmd)
		return
	case CmdChangePassphrase:
		v.changePassphrase(cmd)
		return
	case "get_contacts", "get_history", "get_settings", "set_settings":
		v.localData(cmd)
		return
	case "replace_contact":
		var r client.V3ReplacementRequest
		params := map[string]any{"profile_id": &r.ProfileID,
			"contact_id": &r.ContactID, "identity": &r.Identity}
		if v3Fields(cmd.Params, params) && len(params) == 0 {
			q, err := v.storage.BeginReplacement(r)
			if err != nil {
				v.d.emitError(cmd.ID, "replacement_failed", "check the selected contact")
			} else {
				v.d.emit(EvtResponse, cmd.ID, q)
			}
			return
		}
	case "confirm_replacement":
		var p v3ReplacementAnswer
		params := map[string]any{"request_id": &p.ID, "accepted": &p.Accepted}
		if v3Fields(cmd.Params, params) && len(params) == 0 {
			if err := v.storage.ConfirmReplacement(v.d.ctx, p.ID, p.Accepted); err != nil {
				v.d.emitError(cmd.ID, "replacement_failed", "replacement not confirmed")
			} else {
				v.d.emit(EvtResponse, cmd.ID, map[string]bool{"replaced": p.Accepted})
			}
			return
		}
	case CmdVerifyResponse:
		v.reply(cmd)
		return
	default:
		v.d.emitError(cmd.ID, "unknown_command", "unknown v3 command")
		return
	}
	v.d.emitError(cmd.ID, "invalid_params", "invalid v3 parameters")
}

func (v *v3Daemon) watchProfile(ready client.V3Ready) {
	profile := v.storage.Active()
	v.pumps.Go(func() {
		code, err := v.storage.WaitHistoryWarning(v.d.ctx, ready.ProfileID)
		if err == nil {
			v.publish(profile, func() {
				v.d.emit("history_warning", "", v3HistoryWarning{ready.ProfileID, code})
			})
		}
	})
}

// An event can already be in hand when a profile switch starts.
// Serialize the final check and write with publication of ready.
func (v *v3Daemon) publish(profile *client.V3Profile, send func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.d.ctx.Err() == nil && v.storage.Active() == profile {
		send()
	}
}

type v3HistoryWarning struct {
	ProfileID string `json:"profile_id"`
	Code      string `json:"code"`
}

type v3ProfileParams struct {
	ProfileID string `json:"profile_id"`
}

type v3SettingsParams struct {
	ProfileID string            `json:"profile_id"`
	Settings  client.V3Settings `json:"settings"`
}

func (v *v3Daemon) localData(cmd Command) {
	var profile string
	var raw json.RawMessage
	fields := map[string]any{"profile_id": &profile}
	if cmd.CMD == "set_settings" {
		fields["settings"] = &raw
	}
	if !v3Fields(cmd.Params, fields) || len(fields) != 0 {
		v.d.emitError(cmd.ID, "invalid_params", "invalid profile parameters")
		return
	}
	var next *client.V3Settings
	if raw != nil {
		next = new(client.V3Settings)
		fields = map[string]any{"local_name": &next.LocalName, "theme": &next.Theme,
			"log_level": &next.LogLevel, "disable_history": &next.DisableHistory}
		if !v3Fields(raw, fields) || len(fields) != 0 || !next.Valid() {
			v.d.emitError(cmd.ID, "invalid_params", "invalid settings")
			return
		}
	}
	var result any
	var err error
	switch cmd.CMD {
	case "get_contacts":
		result, err = v.storage.Contacts(profile)
	case "get_history":
		result, err = v.storage.History(profile)
	default:
		result, err = v.storage.Settings(profile, next)
	}
	if err != nil {
		v.d.emitError(cmd.ID, "profile_unavailable", "check the selected profile")
		return
	}
	v.d.emit(EvtResponse, cmd.ID, result)
}

type v3RotateParams struct {
	ProfileID string `json:"profile_id"`
	Old       string `json:"old_passphrase"`
	New       string `json:"new_passphrase"`
	Save      bool   `json:"save_to_keychain"`
}

func (v *v3Daemon) changePassphrase(cmd Command) {
	var p v3RotateParams
	fields := map[string]any{
		"profile_id": &p.ProfileID, "old_passphrase": &p.Old,
		"new_passphrase": &p.New, "save_to_keychain": &p.Save,
	}
	if !v3Fields(cmd.Params, fields) || len(fields) != 0 {
		v.d.emitError(cmd.ID, "invalid_params", "invalid rotation request")
		return
	}
	old, next := []byte(p.Old), []byte(p.New)
	defer clear(old)
	defer clear(next)
	v.mu.Lock()
	defer v.mu.Unlock()
	result, err := v.storage.ChangePassphrase(p.ProfileID, old, next, p.Save)
	if err != nil {
		code := "rotation_failed"
		switch {
		case errors.Is(err, client.ErrV3Busy):
			code = "storage_busy"
		case errors.Is(err, client.ErrV3Selection):
			code = "stale_selection"
		case errors.Is(err, client.ErrV3Unlock):
			code = "wrong_passphrase"
		case errors.Is(err, client.ErrV3SamePassphrase),
			errors.Is(err, client.ErrV3Passphrase):
			code = "invalid_params"
		}
		v.d.emitError(cmd.ID, code, "passphrase unchanged")
		return
	}
	v.d.emit(EvtResponse, cmd.ID, result)
}
