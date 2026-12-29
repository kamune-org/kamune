//go:build kamune_v3_integration

package peer

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
)

// Keep UDP orders on the same contact view, prompt scope and owner
// as all other transports.
func (a *V3TestApplication) Broker() (
	V3TestBrokerPeers, engine.V3TestBrokers, V3TestBrokerVerifier,
) {
	return a.relay.V3TestBrokerPeers, a.relay.peers.brokers, a.verify
}

// The interrupted attachment selects the peer. Its complete identity
// determines the stable direction regardless of who sent the invite.
func (a *V3TestApplication) ResumeBroker(
	ctx context.Context, previous V3TestBrokerChat,
	origin engine.V3TestBrokerOrigin, deny bool,
	listen, dial V3TestBrokerConnect,
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	loss, err := a.loss(ctx, previous, false)
	if err != nil {
		return zero, err
	}
	pin := loss.pin
	local := a.relay.peers.owner.book.key.Identity()
	pos, err := pairOrder(local, pin.Identity)
	if err != nil || listen == nil || dial == nil {
		return zero, ErrRouting
	}
	r, err := a.relay.brokerChoice(ctx, pin.Identity,
		engine.V3TestBrokerTarget{}, &origin, pos == pairLo)
	if err != nil {
		return zero, err
	}
	defer r.Close()
	if r.choice.route.pin != pin {
		return zero, ErrPinChanged
	}
	role := V3TestBrokerDial
	if pos == pairLo {
		role = V3TestBrokerListen
	}
	verify := func(ctx context.Context, c V3TestBrokerComparison) error {
		if !c.Pinned || c.Local != local || c.Candidate != pin.Identity ||
			c.Contact != pin.Contact || c.Role != role {
			return ErrVerification
		}
		return peerpin.CheckContext(ctx)
	}
	if pos == pairHi {
		chat, _, err := r.Dial(ctx, previous, deny, verify, dial)
		return chat, err
	}
	return r.choice.resumeListener(ctx, previous, deny, verify, listen)
}

// One discovery-only wait spans setup, registration and all candidate
// attempts. The phase deadline limits service acquisition. A timely
// ClientHello can finish under the independent peer deadline.
func (c *brokerDialChoice) resumeListener(
	parent context.Context, previous V3TestBrokerChat, deny bool,
	verify V3TestBrokerVerifier, connect V3TestBrokerConnect,
) (V3TestBrokerChat, error) {
	var zero V3TestBrokerChat
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if err := c.local.acquire(ctx, verify); err != nil {
		return zero, err
	}
	b := c.local.peers
	defer func() { <-b.pending }()
	l, err := b.owner.selectListener(c.route, false)
	if err != nil {
		return zero, err
	}
	defer l.retire()
	c.route = l.choice
	q, _, err := previous.search(ctx, b.owner, l.choice, deny)
	if err != nil {
		return zero, err
	}
	if q.wait == nil {
		return zero, ErrState
	}
	go func() {
		if q.awaitShared() != waitAttached {
			cancel()
		}
	}()
	for time.Now().Before(q.wait.end) {
		x, err := l.prepare(ctx, q.loss.prior.DenyFallback)
		if err != nil {
			return zero, err
		}
		d := brokerReconnect{x: x, local: c.local, verify: verify}
		chat, _, err := d.run(func(ctx context.Context) (reconnectPath, error) {
			return d.trial(ctx, c, q.wait.end, connect)
		})
		chat, again, err := q.acceptCandidate(x, chat, err)
		if err == nil {
			<-q.wait.done
			if q.wait.result != waitAttached {
				chat.Interrupt()
				return zero, ErrRouting
			}
			return chat, nil
		}
		if !again {
			return zero, err
		}
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-time.After(min(time.Until(q.wait.end),
			250*time.Millisecond+rand.N(50*time.Millisecond+1))):
		}
	}
	return zero, ErrDiscoveryDeadline
}
