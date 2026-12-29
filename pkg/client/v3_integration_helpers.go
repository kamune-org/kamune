//go:build kamune_v3_integration

package client

import (
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerprompt"
)

func (p *V3Profile) Prompts() *peerprompt.Scope { return p.app.Prompts() }

func (p *V3Profile) ForContact(ref [16]byte) (*peer.V3Application, error) {
	return p.app.ForContact(ref)
}
