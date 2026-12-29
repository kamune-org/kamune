//go:build kamune_v3_integration

package client

import (
	"context"

	"github.com/kamune-org/kamune/internal/peerprompt"
)

// Bind delivery to the original scope. A dialog cannot answer a later
// profile's comparison even when the store and contact are identical.
func (c *V3Client) Next(ctx context.Context) (peerprompt.Question, error) {
	p := c.Active()
	return c.next(ctx, p)
}
