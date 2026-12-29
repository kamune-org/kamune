//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// V3TestApplication binds one explicit contact, store, prompt scope
// and session owner across TCP and relay. The caller owns the store
// and closes it only after the application has stopped.
type V3TestApplication struct {
	relay   *relayPeers
	tcp     *admission
	prompts *peerprompt.Scope
}

func V3TestOpenApplication(
	ctx context.Context, o engine.V3TestOwner,
	client relayconn.V3TestClient,
) (*V3TestApplication, error) {
	if !testing.Testing() {
		return nil, engine.ErrV3TestOnly
	}
	prompts, err := peerprompt.New(ctx, o.Key.Identity())
	if err != nil {
		return nil, err
	}
	b, err := openRelayPeers(ctx, o, client)
	if err != nil {
		prompts.Close()
		return nil, err
	}
	return &V3TestApplication{
		relay: b, tcp: newAdmission(initialBudgets()), prompts: prompts,
	}, nil
}

// ForContact selects a local reference without changing any other
// attempt. Close on any view shuts down the entire application.
func (a *V3TestApplication) ForContact(
	ref peerpin.Contact,
) (*V3TestApplication, error) {
	b, err := a.relay.ForContact(ref)
	if err != nil {
		return nil, err
	}
	relay := *a.relay
	relay.V3TestBrokerPeers = b
	return &V3TestApplication{&relay, a.tcp, a.prompts}, nil
}

// A revocation captures one verified relationship, including its
// revision. It cannot follow a newer pairing or another open store.
type V3TestRevocation struct {
	routingSecret
	owner  *localOwner
	pin    peerpin.Revision
	before peerstate.PairRevision
}

func (a *V3TestApplication) SelectRevocation(
	ctx context.Context, expected attest.PublicIdentity,
) (V3TestRevocation, error) {
	b := a.relay.peers
	pin, err := b.pins.Snapshot(ctx)
	if err != nil {
		return V3TestRevocation{}, err
	}
	if pin.Number == 0 || pin.Identity != expected {
		return V3TestRevocation{}, ErrPinChanged
	}
	o := b.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	r := V3TestRevocation{owner: o, pin: pin}
	err = o.read(pin, func(l *peerstate.Ledger) error {
		r.before = revision(l, pin.Identity)
		return peerpin.CheckContext(ctx)
	})
	if err != nil {
		return V3TestRevocation{}, err
	}
	return r, nil
}

func (r V3TestRevocation) Paired() bool {
	return r.before.Generation != (peerstate.Generation{})
}

func (r V3TestRevocation) Revoke() error {
	if r.owner == nil {
		return ErrState
	}
	return r.owner.revoke(r.pin, r.before)
}

// A distinct local operation. The new identity is supplied explicitly,
// never by a failed handshake. Both pins and the old pairing revision
// are fixed before the caller displays the replacement question.
type V3TestReplacement struct {
	routingSecret
	commit func(context.Context) error
}

func (a *V3TestApplication) SelectReplacement(
	ctx context.Context, old, next attest.PublicIdentity,
) (V3TestReplacement, error) {
	var zero V3TestReplacement
	b := a.relay.peers
	if _, err := next.MarshalBinary(); err != nil || next == old ||
		next == b.owner.book.key.Identity() {
		return zero, ErrPinChanged
	}
	r, err := a.SelectRevocation(ctx, old)
	if err != nil {
		return zero, err
	}
	var spent atomic.Bool
	return V3TestReplacement{commit: func(ctx context.Context) error {
		if !spent.CompareAndSwap(false, true) {
			return ErrPinChanged
		}
		return r.owner.retireContact(r.pin, r.before, next, func() error {
			err := b.ledger.Replace(ctx, r.pin, r.before, next)
			if errors.Is(err, engine.ErrV3Uncertain) ||
				errors.Is(err, engine.ErrV3Closed) {
				return r.owner.fence(err)
			}
			return err
		})
	}}, nil
}

func (r V3TestReplacement) Approve(ctx context.Context) error {
	if r.commit == nil {
		return ErrPinChanged
	}
	return r.commit(ctx)
}

var ErrStorageBusy = errors.New("close active chats and attempts first")

// Serialize rekeying with new attempts, publication and detachment.
// Keep the same identity and coordinator after a successful rotation.
func (a *V3TestApplication) RotateStorage(
	ctx context.Context, f *engine.V3TestFile, store *engine.V3TestOwner,
	old, next []byte,
) (*engine.V3TestFile, error) {
	o := a.relay.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if err := o.available(); err != nil {
		return nil, err
	}
	if store == nil || !o.book.key.SameActive(store.Key) {
		return nil, ErrPinChanged
	}
	if len(o.pending) != 0 || len(o.links) != 0 {
		return nil, ErrStorageBusy
	}
	return f.Rotate(ctx, store, old, next)
}

func (a *V3TestApplication) Prompts() *peerprompt.Scope { return a.prompts }

func (a *V3TestApplication) Close() error {
	a.prompts.Close()
	a.tcp.shutdown()
	return a.relay.close()
}

func (a *V3TestApplication) verify(
	ctx context.Context, c V3TestBrokerComparison,
) error {
	if c.Role != V3TestBrokerDial && c.Role != V3TestBrokerListen {
		return ErrVerification
	}
	return a.prompts.Verify(ctx, c.Contact, c.Local, c.Candidate,
		c.Role == V3TestBrokerDial, c.Pinned)
}

func (a *V3TestApplication) direct() directOptions {
	return directOptions{pins: a.relay.peers.pins,
		verify: func(ctx context.Context, c comparison) error {
			return a.verify(ctx, V3TestBrokerComparison{
				Local: c.local, Candidate: c.candidate, Role: V3TestBrokerRole(c.side),
				Contact: c.contact, Pinned: c.pinned,
			})
		}}
}

func applicationChat(
	r directResult, err error,
) (V3TestBrokerChat, error) {
	if err != nil {
		return V3TestBrokerChat{}, err
	}
	return V3TestBrokerChat{
		r: r.records, id: r.id, reading: new(atomic.Bool),
	}, nil
}

func (a *V3TestApplication) Dial(
	ctx context.Context, addr string,
) (V3TestBrokerChat, error) {
	return applicationChat(a.relay.peers.owner.dialDirect(ctx, addr, a.direct()))
}

// Accept owns the one-shot test listener. Capture the order before
// waiting. Cancellation and owner shutdown both interrupt AcceptTCP.
func (a *V3TestApplication) Accept(
	ctx context.Context, ln *net.TCPListener,
) (V3TestBrokerChat, error) {
	defer func() { _ = ln.Close() }()
	w, err := a.relay.peers.owner.waitDirect(ctx, a.tcp, a.direct())
	if err != nil {
		return V3TestBrokerChat{}, err
	}
	//nolint:contextcheck // Child of ctx also canceled by owner shutdown.
	stop := context.AfterFunc(w.setup.ctx, func() { _ = ln.Close() })
	defer stop()
	c, err := ln.AcceptTCP()
	if err != nil {
		return V3TestBrokerChat{}, errors.Join(err, w.cancel())
	}
	return applicationChat(w.accept(c, time.Now()))
}

type V3TestIncoming struct{ waiting <-chan relayResult }

func (i V3TestIncoming) Wait() (V3TestBrokerChat, error) {
	if i.waiting != nil {
		if result, ok := <-i.waiting; ok {
			return result.chat, result.err
		}
	}
	return V3TestBrokerChat{}, ErrState
}

func (a *V3TestApplication) Invite(
	ctx context.Context, target engine.V3TestRelayTarget,
	deployment attest.PublicIdentity, expiry uint64,
) (string, V3TestIncoming, error) {
	link, ch, err := a.relay.invite(ctx, target, deployment,
		attest.PublicIdentity{}, expiry, a.verify, nil)
	return link, V3TestIncoming{ch}, err
}

func (a *V3TestApplication) OfferRelay(
	ctx context.Context, target engine.V3TestRelayTarget,
	deployment attest.PublicIdentity, expiry uint64,
	ready func(uint64, func() (string, error)),
) (V3TestBrokerChat, error) {
	ch, err := a.relay.offer(ctx, target, deployment,
		attest.PublicIdentity{}, expiry, a.verify, nil,
		func(end uint64, share func() (string, error)) error {
			ready(end, share)
			return nil
		})
	if err != nil {
		return V3TestBrokerChat{}, err
	}
	return V3TestIncoming{ch}.Wait()
}

func (a *V3TestApplication) Redeem(
	ctx context.Context, target engine.V3TestRelayTarget,
	deployment attest.PublicIdentity, link string,
) (V3TestBrokerChat, error) {
	return a.relay.redeem(ctx, target, deployment, attest.PublicIdentity{},
		link, a.verify)
}
