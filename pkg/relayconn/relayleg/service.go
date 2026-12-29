package relayleg

import (
	"context"
	"net"

	"github.com/coder/websocket"

	"github.com/kamune-org/kamune/internal/peercred"
)

// GenerateAccessKey is the explicit operator action for a new private
// relay. Never generate a key as a fallback for absent configuration.
func GenerateAccessKey() (string, error) { return generateAccessKey() }

// ServiceAccess is shared by all carriers until the service stops.
type ServiceAccess struct{ accessPolicy }

func PublicAccess() ServiceAccess { return ServiceAccess{publicAccess()} }

func PrivateAccess(key string) (ServiceAccess, error) {
	a, err := privateAccess(key)
	return ServiceAccess{a}, err
}

func (a ServiceAccess) Check() error {
	_, err := a.mode()
	return err
}

func (a ServiceAccess) Close() { a.discard() }

type ServiceCarrier struct{ wire frameCarrier }

func StreamCarrier(conn net.Conn) ServiceCarrier {
	return ServiceCarrier{streamCarrier{conn}}
}

func SocketCarrier(conn *websocket.Conn) ServiceCarrier {
	return ServiceCarrier{socketCarrier{conn}}
}

// Answer requires an active service admission reservation. An invalid
// access binder or malformed hello closes the connection silently.
func (c ServiceCarrier) Answer(
	ctx context.Context, a ServiceAccess, signer peercred.RelaySigner,
) (ServiceRecords, error) {
	var r ServiceRecords
	defer func() {
		if r.leg == nil {
			c.wire.abort()
		}
	}()
	if err := a.Check(); err != nil {
		return r, err
	}
	raw, err := c.wire.read(ctx, frameBounds{clientSize, clientSize})
	if err != nil {
		return r, err
	}
	pending, reply, err := answer(a.accessPolicy, signer, raw)
	if err != nil {
		return r, err
	}
	defer pending.discard()
	if err = c.wire.write(ctx, reply); err != nil {
		return r, err
	}
	r.recordState, err = takeRecords(pending.server, false, c.wire)
	return r, err
}

type ServiceRecords struct{ recordState }

func (r ServiceRecords) Close() { r.close() }

func (r ServiceRecords) Send(ctx context.Context, raw []byte) error {
	return r.send(ctx, raw)
}

func (r ServiceRecords) Receive(ctx context.Context) ([]byte, error) {
	return r.receive(ctx)
}

// The registration driver calls this once, only after accepting
// Registered. Do not infer registration from a pair of counters.
func (r ServiceRecords) Registered() error {
	l := r.leg
	if l == nil {
		return errClosed
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keys == nil {
		return errClosed
	}
	if l.registered || l.c2s.seq != 1 || l.s2c.seq != 1 {
		return errOrder
	}
	l.registered = true
	return nil
}
