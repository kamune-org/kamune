//go:build !kamune_v3_profile || kamune_v3_integration

package client

import (
	"context"

	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
)

type clientRuntime struct {
	answer  *peerprompt.Scope
	replace *replacement
	client  relayconn.Client
}

type channels struct {
	invite     *chatInvitation
	broker     broker.Client
	chats      map[string]*chatState
	revoke     *revoke
	app        *peer.Application
	signatures bool
}

// New creates a network client. Select and unlock a profile before
// starting a chat. The caller must keep relay access open until Close
// returns and must provide an explicit public or private relay policy.
func New(
	ctx context.Context, application uint8,
	client relayconn.Client, keys Keychain,
) (*Client, error) {
	if err := client.Check(); err != nil {
		return nil, err
	}
	return newWithRuntime(ctx, application, keys, clientRuntime{client: client})
}

func (c *clientState) invalidate() {
	c.answer, c.replace = nil, nil
}

func (c *clientState) start(p *Profile) error {
	if err := p.owner.Ledger.EnableClient(c.application); err != nil {
		return err
	}
	app, err := peer.OpenApplication(c.ctx, p.owner, c.client)
	p.app = app
	return err
}

func (p *Profile) stop() error {
	p.stopChats("")
	return p.app.Close()
}

func (p *Profile) Pinned(
	ctx context.Context, ref [16]byte,
) (attest.PublicIdentity, error) {
	_, pins, err := p.owner.Ledger.ForContact(ref)
	if err != nil {
		return attest.PublicIdentity{}, err
	}
	r, err := pins.Snapshot(ctx)
	return r.Identity, err
}
