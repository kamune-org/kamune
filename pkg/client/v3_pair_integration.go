//go:build kamune_v3_integration

package client

import (
	"time"

	"github.com/kamune-org/kamune/internal/peer"
)

// pairMu orders presentation, decisions and the one pending write.
// It never guards retirement. Closing a chat, revoking and changing
// profiles can all interrupt a blocked write without acquiring it.
func (x *v3Chat) pairCommand(
	chat peer.V3TestBrokerChat, r V3ChatCommand,
) error {
	x.pairMu.Lock()
	defer x.pairMu.Unlock()
	if x.ctx.Err() != nil {
		return ErrV3Chat
	}
	var a peer.V3TestPairAction
	var err error
	switch r.Action {
	case "pair":
		a, err = chat.AskToPair()
	case "replace_pair":
		a, err = chat.AskToReplacePair()
	case "approve_pair", "decline_pair", "approve_replace", "decline_replace":
		replace := r.Action == "approve_replace" || r.Action == "decline_replace"
		if replace != x.attempt.ReplacesPair() {
			return ErrV3Selection
		}
		if x.request == "" || r.RequestID != x.request {
			return ErrV3Selection
		}
		q := x.prompt
		x.prompt, x.request = peer.V3TestPairPrompt{}, ""
		a, err = chat.DecidePair(q, r.Action == "approve_pair" ||
			r.Action == "approve_replace")
	case "cancel_pair":
		a, err = chat.CancelPair(x.attempt)
	default:
		return ErrV3Request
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

func (x *v3Chat) incoming(
	chat peer.V3TestBrokerChat, a peer.V3TestPairAction,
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

func (x *v3Chat) endPair(kind string) {
	x.attempt = peer.V3TestPairAction{}
	x.prompt, x.request = peer.V3TestPairPrompt{}, ""
	x.emit(V3ChatEvent{Kind: kind, Paired: kind == "paired"})
}

func (x *v3Chat) watchPair(a peer.V3TestPairAction) {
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
func (x *v3Chat) drive(
	chat peer.V3TestBrokerChat, a peer.V3TestPairAction,
) error {
	if !a.HasAttempt() {
		return peer.ErrPairState
	}
	if !a.SameAttempt(x.attempt) {
		if a.Stage() == peer.V3PairEnded {
			return peer.ErrPairStale
		}
		x.attempt = a
		x.prompt, x.request = peer.V3TestPairPrompt{}, ""
		go x.watchPair(a)
	}
	for {
		if a.HasWrite() {
			if err := chat.SendPair(a); err != nil {
				return err
			}
		}
		switch a.Stage() {
		case peer.V3PairAsk:
			q, err := chat.PairPrompt(a)
			if err != nil {
				return err
			}
			x.prompt, x.request = q, localID()
			kind := "pair_request"
			if a.ReplacesPair() {
				kind = "replace_request"
			}
			x.emit(V3ChatEvent{Kind: kind, RequestID: x.request,
				Own: x.own, Peer: x.peer})
			return nil
		case peer.V3PairConfirm:
			next, err := chat.ConfirmPair(a)
			if err != nil {
				return err
			}
			a = next
		case peer.V3PairCommit:
			return x.commitPair(chat)
		default:
			return nil
		}
	}
}

func (x *v3Chat) commitPair(chat peer.V3TestBrokerChat) error {
	if err := chat.CommitPair(x.attempt); err != nil {
		x.endPair("pair_failed")
		return err
	}
	x.endPair("paired")
	return nil
}

func (x *v3Chat) finishPair(chat peer.V3TestBrokerChat) {
	x.pairMu.Lock()
	defer x.pairMu.Unlock()
	if !x.attempt.HasAttempt() {
		return
	}
	if x.attempt.Stage() == peer.V3PairCommit {
		_ = x.commitPair(chat)
	} else {
		x.endPair("pair_failed")
	}
}

type V3RevokeQuestion struct {
	ID        string `json:"request_id"`
	ContactID string `json:"contact_id"`
	Peer      string `json:"peer_fingerprint"`
}

type v3Revoke struct {
	until   time.Time
	id      string
	contact string
	action  peer.V3TestRevocation
}

// Select the exact pin and pairing revision, including while offline.
func (c *V3Client) BeginRevoke(
	profile, contact string,
) (V3RevokeQuestion, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero V3RevokeQuestion
	p := c.active
	if p == nil || p.id != profile {
		return zero, ErrV3Selection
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
	app, err := p.ForContact(ref)
	if err != nil {
		return zero, err
	}
	action, err := app.SelectRevocation(c.ctx, id)
	if err != nil {
		return zero, err
	}
	if !action.Paired() {
		return zero, ErrV3Selection
	}
	q := V3RevokeQuestion{ID: localID(), ContactID: contact, Peer: display(id)}
	p.revoke = &v3Revoke{id: q.ID, contact: contact, action: action,
		until: time.Now().Add(2 * time.Minute)}
	return q, nil
}

func (c *V3Client) ConfirmRevoke(profile, id string, accept bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.active
	if p == nil || p.id != profile || p.revoke == nil || p.revoke.id != id {
		return ErrV3Selection
	}
	q := p.revoke
	p.revoke = nil
	if !time.Now().Before(q.until) || c.ctx.Err() != nil {
		return ErrV3Selection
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
