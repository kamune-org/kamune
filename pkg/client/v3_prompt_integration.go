//go:build !kamune_v3_profile || kamune_v3_integration

package client

import (
	"context"

	"github.com/kamune-org/kamune/internal/peerprompt"
)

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
	q, err := p.app.Prompts().Next(ctx)
	if err != nil {
		return peerprompt.Question{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != p || ctx.Err() != nil {
		_ = p.app.Prompts().Answer(q.ID, false)
		return peerprompt.Question{}, peerprompt.ErrStale
	}
	c.answer = p.app.Prompts()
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
