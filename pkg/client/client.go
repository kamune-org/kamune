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

type v3Runtime struct {
	answer  *peerprompt.Scope
	replace *replacement
	client  relayconn.V3Client
}

type v3Channels struct {
	invite *v3Invitation
	broker broker.V3Client
	chats  map[string]*v3Chat
	revoke *v3Revoke
	app    *peer.V3Application
}

// NewV3 creates a network client. Select and unlock a profile before
// starting a chat. The caller must keep relay access open until Close
// returns and must provide an explicit public or private relay policy.
func NewV3(
	ctx context.Context, application uint8,
	client relayconn.V3Client, keys V3Keychain,
) (*V3Client, error) {
	if err := client.Check(); err != nil {
		return nil, err
	}
	return newV3(ctx, application, keys, v3Runtime{client: client})
}

func (c *v3ClientState) invalidate() {
	c.answer, c.replace = nil, nil
}

func (c *v3ClientState) start(p *V3Profile) error {
	if err := p.owner.Ledger.EnableClient(c.application); err != nil {
		return err
	}
	app, err := peer.V3OpenApplication(c.ctx, p.owner, c.client)
	p.app = app
	return err
}

func (p *V3Profile) stop() error {
	p.stopChats("")
	return p.app.Close()
}

func (p *V3Profile) Pinned(
	ctx context.Context, ref [16]byte,
) (attest.PublicIdentity, error) {
	_, pins, err := p.owner.Ledger.ForContact(ref)
	if err != nil {
		return attest.PublicIdentity{}, err
	}
	r, err := pins.Snapshot(ctx)
	return r.Identity, err
}
