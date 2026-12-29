//go:build !kamune_v3_profile || kamune_v3_integration

package relayleg

import (
	"context"
	"errors"

	"github.com/kamune-org/kamune/pkg/attest"
)

// ErrHandshakeRejected identifies a rejected relay reply. A silent
// transport close cannot identify an access failure. Keep it distinct
// from a malformed reply, a registration refusal and peer rejection.
var ErrHandshakeRejected = errors.New("relay handshake rejected")

// Unscoped access is allowed only when explicitly configured public.
func (a ServiceAccess) CheckClient(scoped bool) error {
	mode, err := a.mode()
	if err != nil || mode == privateMode && !scoped {
		return errAccess
	}
	return nil
}

// An authenticated candidate still needs an independent trust decision.
// The caller owns the returned leg even when that decision is pending.
func (c ServiceCarrier) Begin(
	ctx context.Context, a ServiceAccess,
) (ServiceRecords, attest.PublicIdentity, error) {
	var r ServiceRecords
	var id attest.PublicIdentity
	defer func() {
		if r.leg == nil {
			c.wire.abort()
		}
	}()
	if err := a.Check(); err != nil {
		return r, id, err
	}
	attempt, hello, err := begin(a.accessPolicy)
	if err != nil {
		return r, id, err
	}
	defer attempt.discard()
	if err = c.wire.write(ctx, hello); err != nil {
		return r, id, err
	}
	raw, err := c.wire.read(ctx, frameBounds{serverSize, serverSize})
	if errors.Is(err, errFraming) {
		return r, id, errors.Join(ErrHandshakeRejected, err)
	}
	if err != nil {
		return r, id, err
	}
	proven, err := attempt.finish(raw)
	if err != nil {
		return r, id, errors.Join(ErrHandshakeRejected, err)
	}
	defer proven.discard()
	id = proven.client.id
	r.recordState, err = takeRecords(proven.client, true, c.wire)
	return r, id, err
}
