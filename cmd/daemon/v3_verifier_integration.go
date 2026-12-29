//go:build kamune_v3_integration

package main

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/kamune-org/kamune/internal/peerprompt"
)

type v3PeerQuestion struct {
	ChatID    string `json:"chat_id"`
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

func (v *v3Daemon) prompt(ctx context.Context) error {
	if !testing.Testing() {
		return peerprompt.ErrStale
	}
	q, err := v.storage.Next(ctx)
	if err != nil {
		return err
	}
	v.emitQuestion(q)
	return nil
}

func (v *v3Daemon) emitQuestion(q peerprompt.Question) {
	role := "responder"
	if q.Initiator {
		role = "initiator"
	}
	v.d.emit(EvtVerifyPeer, "", v3PeerQuestion{
		ChatID: q.ChatID, ContactID: hex.EncodeToString(q.Contact[:]),
		RequestID: q.ID, Role: role, Own: q.Own, Peer: q.Peer, Pinned: q.Pinned,
	})
}

func (v *v3Daemon) reply(cmd Command) {
	if !testing.Testing() {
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
	if v.storage.Answer(p.RequestID, p.Accepted) != nil {
		v.d.emitError(cmd.ID, "verification_not_found", "no pending comparison")
		return
	}
	// Acknowledge only consumption. A pin or a session can still fail.
	v.d.emit(EvtResponse, cmd.ID, MapS{"status": "ok"})
}
