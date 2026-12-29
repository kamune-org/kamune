//go:build !kamune_v3_profile || kamune_v3_integration

package client

import (
	"context"
	"encoding/hex"

	"github.com/kamune-org/kamune/internal/engine"
)

type Settings = engine.Settings
type Message = engine.Message

type Conversation struct {
	SessionID string    `json:"session_id"`
	ContactID string    `json:"contact_id"`
	Peer      string    `json:"peer_fingerprint"`
	Messages  []Message `json:"messages"`
	Archived  bool      `json:"archived"`
}

type History struct {
	Warning       string         `json:"warning"`
	Conversations []Conversation `json:"conversations"`
}

func (c *Client) Settings(
	profile string, next *Settings,
) (Settings, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.id != profile {
		return Settings{}, ErrSelection
	}
	return c.active.owner.Ledger.Settings(next)
}

// Only the local active profile can browse retained messages. Neither a
// session ID nor a peer-supplied history lookup is a selection method.
func (c *Client) History(profile string) (History, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.id != profile {
		return History{}, ErrSelection
	}
	threads, warning, err := c.active.owner.Ledger.History()
	if err != nil {
		return History{}, err
	}
	out := History{Warning: warning,
		Conversations: make([]Conversation, len(threads))}
	for i, t := range threads {
		out.Conversations[i] = Conversation{
			ContactID: hex.EncodeToString(t.Contact[:]), SessionID: t.ID,
			Peer: display(t.Identity), Archived: t.Archived, Messages: t.Messages,
		}
	}
	return out, nil
}

func (c *Client) WaitHistoryWarning(
	ctx context.Context, profile string,
) (string, error) {
	c.mu.Lock()
	p := c.active
	c.mu.Unlock()
	if p == nil || p.id != profile {
		return "", ErrSelection
	}
	return p.owner.Ledger.WaitHistoryWarning(ctx)
}
