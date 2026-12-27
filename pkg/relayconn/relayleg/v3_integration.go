//go:build kamune_v3_integration

package relayleg

import (
	"context"
	"net"
	"testing"

	"github.com/coder/websocket"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Isolated bridge for the RFC009 driver. Registration, pins and peer
// traffic belong to the owners above this record layer.
type V3TestAccess struct{ access v3Access }

func V3TestPublic() V3TestAccess { return V3TestAccess{publicV3()} }

func V3TestPrivate(key string) (V3TestAccess, error) {
	a, err := privateV3(key)
	return V3TestAccess{a}, err
}

func (a V3TestAccess) Check() error {
	if !testing.Testing() {
		return errV3Access
	}
	_, err := a.access.mode()
	return err
}

func (a V3TestAccess) Close() { a.access.discard() }

type V3TestCarrier struct{ wire v3Carrier }

func V3TestStream(conn net.Conn) V3TestCarrier {
	return V3TestCarrier{v3Stream{conn}}
}

func V3TestSocket(conn *websocket.Conn) V3TestCarrier {
	return V3TestCarrier{v3Socket{conn}}
}

// An authenticated candidate still needs an independent trust decision.
// The caller owns the returned leg even when that decision is pending.
func (c V3TestCarrier) Begin(
	ctx context.Context, a V3TestAccess,
) (V3TestRecords, attest.PublicIdentity, error) {
	var r V3TestRecords
	var id attest.PublicIdentity
	defer func() {
		if r.leg == nil {
			c.wire.abort()
		}
	}()
	if err := a.Check(); err != nil {
		return r, id, err
	}
	attempt, hello, err := beginV3(a.access)
	if err != nil {
		return r, id, err
	}
	defer attempt.discard()
	if err = c.wire.write(ctx, hello); err != nil {
		return r, id, err
	}
	raw, err := c.wire.read(ctx, v3Bounds{v3ServerSize, v3ServerSize})
	if err != nil {
		return r, id, err
	}
	proven, err := attempt.finish(raw)
	if err != nil {
		return r, id, err
	}
	defer proven.discard()
	id = proven.client.id
	r.v3Records, err = takeRecordsV3(proven.client, true, c.wire)
	return r, id, err
}

// Answer requires an active service admission reservation. An invalid
// access binder or malformed hello closes the connection silently.
func (c V3TestCarrier) Answer(
	ctx context.Context, a V3TestAccess, signer peercred.RelaySigner,
) (V3TestRecords, error) {
	var r V3TestRecords
	defer func() {
		if r.leg == nil {
			c.wire.abort()
		}
	}()
	if err := a.Check(); err != nil {
		return r, err
	}
	raw, err := c.wire.read(ctx, v3Bounds{v3ClientSize, v3ClientSize})
	if err != nil {
		return r, err
	}
	pending, reply, err := answerV3(a.access, signer, raw)
	if err != nil {
		return r, err
	}
	defer pending.discard()
	if err = c.wire.write(ctx, reply); err != nil {
		return r, err
	}
	r.v3Records, err = takeRecordsV3(pending.server, false, c.wire)
	return r, err
}

type V3TestRecords struct{ v3Records }

func (r V3TestRecords) Close() { r.close() }

func (r V3TestRecords) Send(ctx context.Context, raw []byte) error {
	return r.send(ctx, raw)
}

func (r V3TestRecords) Receive(ctx context.Context) ([]byte, error) {
	return r.receive(ctx)
}

// The registration driver calls this once, only after accepting
// Registered. Do not infer registration from a pair of counters.
func (r V3TestRecords) Registered() error {
	l := r.leg
	if l == nil {
		return errV3Closed
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keys == nil {
		return errV3Closed
	}
	if l.registered || l.c2s.seq != 1 || l.s2c.seq != 1 {
		return errV3Order
	}
	l.registered = true
	return nil
}
