//go:build !kamune_v3_profile || kamune_v3_integration

package client

import (
	"time"

	"github.com/kamune-org/kamune/internal/peer"
)

// pairMu orders presentation, decisions and the one pending write.
// It never guards retirement. Closing a chat, revoking and changing
// profiles can all interrupt a blocked write without acquiring it.
func (x *chatState) pairCommand(
	chat peer.BrokerChat, r ChatCommand,
) error {
	x.pairMu.Lock()
	defer x.pairMu.Unlock()
	if x.ctx.Err() != nil {
		return ErrChat
	}
	var a peer.PairAction
	var err error
	switch r.Action {
	case "pair":
		a, err = chat.AskToPair()
	case "replace_pair":
		a, err = chat.AskToReplacePair()
	case "approve_pair", "decline_pair", "approve_replace", "decline_replace":
		replace := r.Action == "approve_replace" || r.Action == "decline_replace"
		if replace != x.attempt.ReplacesPair() {
			return ErrSelection
		}
		if x.request == "" || r.RequestID != x.request {
			return ErrSelection
		}
		q := x.prompt
		x.prompt, x.request = peer.PairPrompt{}, ""
		a, err = chat.DecidePair(q, r.Action == "approve_pair" ||
			r.Action == "approve_replace")
	case "cancel_pair":
		a, err = chat.CancelPair(x.attempt)
	default:
		return ErrRequest
	}
	if err != nil {
		return err
	}
	if r.Action == "decline_pair" || r.Action == "decline_replace" ||
		r.Action == "cancel_pair" {
		x.endPair("pair_canceled")
		if a.HasWrite() {
			return chat.SendPair(a)
		}
		return nil
	}
	if a.Result() != 0 {
		return peer.ErrPairRefused
	}
	err = x.drive(chat, a)
	// The queued incoming proposal owns the only approval prompt.
	//nolint:errorlint // Never discard a mixed write or transport failure.
	if (r.Action == "pair" || r.Action == "replace_pair") &&
		err == peer.ErrPairStale &&
		chat.JoinedPairRequest(a) {
		return nil
	}
	return err
}

func (x *chatState) incoming(
	chat peer.BrokerChat, a peer.PairAction,
) {
	x.pairMu.Lock()
	defer x.pairMu.Unlock()
	if x.ctx.Err() != nil {
		return
	}
	if a.Result() != 0 {
		// Busy or stale contenders may require a reply. Only the core
		// can terminate an existing attempt and signal its Done channel.
		if a.HasWrite() {
			_ = chat.SendPair(a)
		}
		return
	}
	_ = x.drive(chat, a)
}

func (x *chatState) endPair(kind string) {
	x.attempt = peer.PairAction{}
	x.prompt, x.request = peer.PairPrompt{}, ""
	x.emit(ChatEvent{Kind: kind, Paired: kind == "paired"})
}

func (x *chatState) watchPair(a peer.PairAction) {
	select {
	case <-a.Done():
	case <-x.ctx.Done():
		return
	}
	x.pairMu.Lock()
	defer x.pairMu.Unlock()
	// A proposal may have replaced a waiting request. Its old timer
	// cannot consume the proposal's approval or announce success.
	if a.SameAttempt(x.attempt) && a.Failed() {
		x.endPair("pair_failed")
	}
}

// A valid peer proof can arrive before or after our write completes.
// Drive only the next step the core reports ready, on both paths.
func (x *chatState) drive(
	chat peer.BrokerChat, a peer.PairAction,
) error {
	if !a.HasAttempt() {
		return peer.ErrPairState
	}
	if !a.SameAttempt(x.attempt) {
		if a.Stage() == peer.PairEnded {
			return peer.ErrPairStale
		}
		x.attempt = a
		x.prompt, x.request = peer.PairPrompt{}, ""
		go x.watchPair(a)
	}
	for {
		if a.HasWrite() {
			if err := chat.SendPair(a); err != nil {
				return err
			}
		}
		switch a.Stage() {
		case peer.PairAsk:
			q, err := chat.PairPrompt(a)
			if err != nil {
				return err
			}
			x.prompt, x.request = q, localID()
			kind := "pair_request"
			if a.ReplacesPair() {
				kind = "replace_request"
			}
			x.emit(ChatEvent{Kind: kind, RequestID: x.request,
				Own: x.own, Peer: x.peer})
			return nil
		case peer.PairConfirm:
			next, err := chat.ConfirmPair(a)
			if err != nil {
				return err
			}
			a = next
		case peer.PairCommit:
			return x.commitPair(chat)
		default:
			return nil
		}
	}
}

func (x *chatState) commitPair(chat peer.BrokerChat) error {
	if err := chat.CommitPair(x.attempt); err != nil {
		x.endPair("pair_failed")
		return err
	}
	x.endPair("paired")
	return nil
}

func (x *chatState) finishPair(chat peer.BrokerChat) {
	x.pairMu.Lock()
	defer x.pairMu.Unlock()
	if !x.attempt.HasAttempt() {
		return
	}
	if x.attempt.Stage() == peer.PairCommit {
		_ = x.commitPair(chat)
	} else {
		x.endPair("pair_failed")
	}
}

type RevokeQuestion struct {
	ID        string `json:"request_id"`
	ContactID string `json:"contact_id"`
	Peer      string `json:"peer_fingerprint"`
}

type revoke struct {
	until   time.Time
	id      string
	contact string
	action  peer.Revocation
}

// Select the exact pin and pairing revision, including while offline.
func (c *Client) BeginRevoke(
	profile, contact string,
) (RevokeQuestion, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero RevokeQuestion
	p := c.active
	if p == nil || p.id != profile {
		return zero, ErrSelection
	}
	p.revoke = nil
	ref, err := contactRef(contact)
	if err != nil {
		return zero, err
	}
	id, err := p.Pinned(c.ctx, ref)
	if err != nil {
		return zero, err
	}
	app, err := p.app.ForContact(ref)
	if err != nil {
		return zero, err
	}
	action, err := app.SelectRevocation(c.ctx, id)
	if err != nil {
		return zero, err
	}
	if !action.Paired() {
		return zero, ErrSelection
	}
	q := RevokeQuestion{ID: localID(), ContactID: contact, Peer: display(id)}
	p.revoke = &revoke{id: q.ID, contact: contact, action: action,
		until: time.Now().Add(2 * time.Minute)}
	return q, nil
}

func (c *Client) ConfirmRevoke(profile, id string, accept bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.active
	if p == nil || p.id != profile || p.revoke == nil || p.revoke.id != id {
		return ErrSelection
	}
	q := p.revoke
	p.revoke = nil
	if !time.Now().Before(q.until) || c.ctx.Err() != nil {
		return ErrSelection
	}
	if !accept {
		return nil
	}
	if err := q.action.Revoke(); err != nil {
		return err
	}
	p.stopChats(q.contact)
	return nil
}
