//go:build kamune_v3_integration

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kamune-org/kamune/internal/peerprompt"
)

// Separate from the shipping command dispatcher until the coordinated
// client switch. No legacy verification mode or peer database is used.
type v3Verifier struct {
	d     *Daemon
	scope *peerprompt.Scope
}

type v3PeerQuestion struct {
	ContactID string `json:"contact_id"`
	RequestID string `json:"request_id"`
	Role      string `json:"role"`
	Own       string `json:"own_fingerprint"`
	Peer      string `json:"peer_fingerprint"`
	Pinned    bool   `json:"pinned"`
}

type v3PeerAnswer struct {
	RequestID string `json:"request_id"`
	Accepted  bool   `json:"accepted"`
}

func (v v3Verifier) prompt(ctx context.Context) error {
	if !testing.Testing() {
		return peerprompt.ErrStale
	}
	q, err := v.scope.Next(ctx)
	if err != nil {
		return err
	}
	role := "responder"
	if q.Initiator {
		role = "initiator"
	}
	v.d.emit(EvtVerifyPeer, "", v3PeerQuestion{
		ContactID: hex.EncodeToString(q.Contact[:]),
		RequestID: q.ID, Role: role, Own: q.Own, Peer: q.Peer, Pinned: q.Pinned,
	})
	return nil
}

// Read an exact object. Standard struct unmarshalling alone accepts
// duplicate, case-aliased and null fields, including an absent verdict.
func v3Fields(raw []byte, fields map[string]any) bool {
	if !json.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return false
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		dst := fields[name]
		if err != nil || !ok || dst == nil {
			return false
		}
		delete(fields, name)
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) ||
			json.Unmarshal(value, dst) != nil {
			return false
		}
	}
	return true
}

func (v v3Verifier) reply(line []byte) {
	if !testing.Testing() {
		return
	}
	var cmd Command
	fields := map[string]any{
		"type": &cmd.Type, "id": &cmd.ID, "cmd": &cmd.CMD, "params": &cmd.Params,
	}
	if len(line) > maxScanTokenSize || !v3Fields(line, fields) ||
		cmd.Type != "cmd" || cmd.CMD != CmdVerifyResponse {
		v.d.emitError("", "invalid_json", "invalid verification command")
		return
	}
	var p v3PeerAnswer
	params := map[string]any{"request_id": &p.RequestID, "accepted": &p.Accepted}
	if !v3Fields(cmd.Params, params) || len(params) != 0 ||
		len(p.RequestID) != 32 || strings.ToLower(p.RequestID) != p.RequestID {
		v.d.emitError(cmd.ID, "invalid_params", "invalid verification answer")
		return
	}
	if _, err := hex.DecodeString(p.RequestID); err != nil {
		v.d.emitError(cmd.ID, "invalid_params", "invalid verification answer")
		return
	}
	if v.scope.Answer(p.RequestID, p.Accepted) != nil {
		v.d.emitError(cmd.ID, "verification_not_found", "no pending comparison")
		return
	}
	// Acknowledge only consumption. A pin or a session can still fail.
	v.d.emit(EvtResponse, cmd.ID, MapS{"status": "ok"})
}
