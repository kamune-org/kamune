//go:build kamune_v3_integration

package client

import (
	"context"
	"net"
	"testing"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

type v3Runtime struct {
	answer  *peerprompt.Scope
	replace *replacement
	client  relayconn.V3TestClient
}

type v3Channels struct {
	invite       *v3Invitation
	brokerSocket func(context.Context) (net.PacketConn, error)
	chats        map[string]*v3Chat
	revoke       *v3Revoke
	app          *peer.V3TestApplication
}

func NewV3(
	ctx context.Context, application uint8,
	client relayconn.V3TestClient, keys V3Keychain,
) (*V3Client, error) {
	if !testing.Testing() {
		return nil, engine.ErrV3TestOnly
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
	app, err := peer.V3TestOpenApplication(c.ctx, p.owner, c.client)
	p.app = app
	return err
}

func (p *V3Profile) stop() error {
	p.stopChats("")
	return p.app.Close()
}

func (p *V3Profile) Prompts() *peerprompt.Scope { return p.app.Prompts() }

func (p *V3Profile) ForContact(ref [16]byte) (*peer.V3TestApplication, error) {
	return p.app.ForContact(ref)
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
