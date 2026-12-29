//go:build kamune_v3_integration

package client

import (
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerprompt"
)

func (p *Profile) Prompts() *peerprompt.Scope { return p.app.Prompts() }

func (p *Profile) ForContact(ref [16]byte) (*peer.Application, error) {
	return p.app.ForContact(ref)
}
