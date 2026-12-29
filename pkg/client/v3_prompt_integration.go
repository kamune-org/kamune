//go:build kamune_v3_integration

package client

import (
	"context"

	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/fingerprint"
)

// V3Ready is safe to display. A keychain save failure is distinct
// from an unlock failure. The owner is already active at this point.
type V3Ready struct {
	ProfileID      string `json:"profile_id"`
	OwnFingerprint string `json:"own_fingerprint"`
	Saved          bool   `json:"saved"`
}

func (p *V3Profile) Ready() (V3Ready, error) {
	digest, err := p.Identity().PeerFingerprint()
	if err != nil {
		return V3Ready{}, err
	}
	return V3Ready{ProfileID: p.id,
		OwnFingerprint: fingerprint.EnglishV1(digest)}, nil
}

// Submit a manual or saved passphrase, never both. Use only the
// ticket's stored intent and file, even if the UI path has changed.
func (c *V3Client) Submit(
	id string, pass []byte, saved, remember bool,
) (V3Ready, error) {
	var zero V3Ready
	s, err := c.Selection(id)
	if err != nil {
		return zero, err
	}
	if s.mode == V3Incognito && (remember || saved) ||
		saved && (remember || len(pass) != 0 || s.mode != V3Reopen) {
		return zero, ErrV3Request
	}
	var p *V3Profile
	if saved {
		p, err = s.UnlockSaved()
	} else {
		p, err = s.Unlock(pass)
	}
	if err != nil {
		return zero, err
	}
	result, err := p.Ready()
	if err == nil && remember {
		result.Saved = c.Remember(p, pass) == nil
	}
	return result, err
}

// Bind delivery to the original scope. A dialog cannot answer a later
// profile's comparison even when the store and contact are identical.
func (c *V3Client) Next(ctx context.Context) (peerprompt.Question, error) {
	p := c.Active()
	return c.next(ctx, p)
}

// A long-running dispatcher cannot consume the next profile's question.
func (c *V3Client) NextFor(
	ctx context.Context, profile string,
) (peerprompt.Question, error) {
	p := c.Active()
	if p == nil || p.id != profile {
		return peerprompt.Question{}, peerprompt.ErrStale
	}
	return c.next(ctx, p)
}

func (c *V3Client) next(
	ctx context.Context, p *V3Profile,
) (peerprompt.Question, error) {
	if p == nil {
		return peerprompt.Question{}, peerprompt.ErrStale
	}
	q, err := p.Prompts().Next(ctx)
	if err != nil {
		return peerprompt.Question{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != p || ctx.Err() != nil {
		_ = p.Prompts().Answer(q.ID, false)
		return peerprompt.Question{}, peerprompt.ErrStale
	}
	c.answer = p.Prompts()
	return q, nil
}

func (c *V3Client) Answer(id string, accept bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.answer == nil {
		return peerprompt.ErrStale
	}
	if err := c.answer.Answer(id, accept); err != nil {
		return err
	}
	c.answer = nil
	return nil
}
