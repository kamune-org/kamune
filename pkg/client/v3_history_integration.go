//go:build kamune_v3_integration

package client

import (
	"context"
	"encoding/hex"

	"github.com/kamune-org/kamune/internal/engine"
)

// Preferences are local to each client. History belongs to the profile.
const (
	Terminal uint8 = 1
	Bus      uint8 = 2
	Daemon   uint8 = 3
)

type V3Settings = engine.V3Settings
type V3Message = engine.V3Message

type V3Conversation struct {
	SessionID string      `json:"session_id"`
	ContactID string      `json:"contact_id"`
	Peer      string      `json:"peer_fingerprint"`
	Messages  []V3Message `json:"messages"`
	Archived  bool        `json:"archived"`
}

type V3History struct {
	Warning       string           `json:"warning"`
	Conversations []V3Conversation `json:"conversations"`
}

func (c *V3Client) Settings(
	profile string, next *V3Settings,
) (V3Settings, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.id != profile {
		return V3Settings{}, ErrV3Selection
	}
	return c.active.owner.Ledger.Settings(next)
}

// Only the local active profile can browse retained messages. Neither a
// session ID nor a peer-supplied history lookup is a selection method.
func (c *V3Client) History(profile string) (V3History, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.id != profile {
		return V3History{}, ErrV3Selection
	}
	threads, warning, err := c.active.owner.Ledger.History()
	if err != nil {
		return V3History{}, err
	}
	out := V3History{Warning: warning,
		Conversations: make([]V3Conversation, len(threads))}
	for i, t := range threads {
		out.Conversations[i] = V3Conversation{
			ContactID: hex.EncodeToString(t.Contact[:]), SessionID: t.ID,
			Peer: display(t.Identity), Archived: t.Archived, Messages: t.Messages,
		}
	}
	return out, nil
}

func (c *V3Client) WaitHistoryWarning(
	ctx context.Context, profile string,
) (string, error) {
	c.mu.Lock()
	p := c.active
	c.mu.Unlock()
	if p == nil || p.id != profile {
		return "", ErrV3Selection
	}
	return p.owner.Ledger.WaitHistoryWarning(ctx)
}
