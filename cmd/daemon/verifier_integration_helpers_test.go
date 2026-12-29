//go:build kamune_v3_integration

package main

import (
	"context"
	"testing"

	"github.com/kamune-org/kamune/internal/peerprompt"
)

func (v *dispatcher) prompt(ctx context.Context) error {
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
