//go:build !kamune_v3_profile || kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerprompt"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/relayconn"
)

// Application binds one explicit contact, store, prompt scope
// and session owner across TCP and relay. The caller owns the store
// and closes it only after the application has stopped.
type Application struct {
	relay   *relayPeers
	tcp     *admission
	prompts *peerprompt.Scope
}

func OpenApplication(
	ctx context.Context, o engine.Owner,
	client relayconn.Client,
) (*Application, error) {
	prompts, err := peerprompt.New(ctx, o.Key.Identity())
	if err != nil {
		return nil, err
	}
	b, err := openRelayPeers(ctx, o, client)
	if err != nil {
		prompts.Close()
		return nil, err
	}
	return &Application{
		relay: b, tcp: newAdmission(initialBudgets()), prompts: prompts,
	}, nil
}

// ForContact selects a local reference without changing any other
// attempt. Close on any view shuts down the entire application.
func (a *Application) ForContact(
	ref peerpin.Contact,
) (*Application, error) {
	b, err := a.relay.ForContact(ref)
	if err != nil {
		return nil, err
	}
	relay := *a.relay
	relay.BrokerPeers = b
	return &Application{&relay, a.tcp, a.prompts}, nil
}

// A revocation captures one verified relationship, including its
// revision. It cannot follow a newer pairing or another open store.
type Revocation struct {
	routingSecret
	owner  *localOwner
	pin    peerpin.Revision
	before peerstate.PairRevision
}

func (a *Application) SelectRevocation(
	ctx context.Context, expected attest.PublicIdentity,
) (Revocation, error) {
	b := a.relay.peers
	pin, err := b.pins.Snapshot(ctx)
	if err != nil {
		return Revocation{}, err
	}
	if pin.Number == 0 || pin.Identity != expected {
		return Revocation{}, ErrPinChanged
	}
	o := b.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	r := Revocation{owner: o, pin: pin}
	err = o.read(pin, func(l *peerstate.Ledger) error {
		r.before = revision(l, pin.Identity)
		return peerpin.CheckContext(ctx)
	})
	if err != nil {
		return Revocation{}, err
	}
	return r, nil
}

func (r Revocation) Paired() bool {
	return r.before.Generation != (peerstate.Generation{})
}

func (r Revocation) Revoke() error {
	if r.owner == nil {
		return ErrState
	}
	return r.owner.revoke(r.pin, r.before)
}

// A distinct local operation. The new identity is supplied explicitly,
// never by a failed handshake. Both pins and the old pairing revision
// are fixed before the caller displays the replacement question.
type Replacement struct {
	routingSecret
	commit func(context.Context) error
}

func (a *Application) SelectReplacement(
	ctx context.Context, old, next attest.PublicIdentity,
) (Replacement, error) {
	var zero Replacement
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
	return Replacement{commit: func(ctx context.Context) error {
		if !spent.CompareAndSwap(false, true) {
			return ErrPinChanged
		}
		return r.owner.retireContact(r.pin, r.before, next, func() error {
			err := b.ledger.Replace(ctx, r.pin, r.before, next)
			if errors.Is(err, engine.ErrUncertain) ||
				errors.Is(err, engine.ErrClosed) {
				return r.owner.fence(err)
			}
			return err
		})
	}}, nil
}

func (r Replacement) Approve(ctx context.Context) error {
	if r.commit == nil {
		return ErrPinChanged
	}
	return r.commit(ctx)
}

var ErrStorageBusy = errors.New("close active chats and attempts first")

// Serialize rekeying with new attempts, publication and detachment.
// Keep the same identity and coordinator after a successful rotation.
func (a *Application) RotateStorage(
	ctx context.Context, f *engine.File, store *engine.Owner,
	old, next []byte,
) (*engine.File, error) {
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

func (a *Application) Prompts() *peerprompt.Scope { return a.prompts }

func (a *Application) Close() error {
	a.prompts.Close()
	a.tcp.shutdown()
	return a.relay.close()
}

func (a *Application) verify(
	ctx context.Context, c BrokerComparison,
) error {
	if c.Role != BrokerDial && c.Role != BrokerListen {
		return ErrVerification
	}
	return a.prompts.Verify(ctx, c.Contact, c.Local, c.Candidate,
		c.Role == BrokerDial, c.Pinned)
}

func (a *Application) direct() directOptions {
	return directOptions{pins: a.relay.peers.pins,
		verify: func(ctx context.Context, c comparison) error {
			return a.verify(ctx, BrokerComparison{
				Local: c.local, Candidate: c.candidate, Role: BrokerRole(c.side),
				Contact: c.contact, Pinned: c.pinned,
			})
		}}
}

func applicationChat(
	r directResult, err error,
) (BrokerChat, error) {
	if err != nil {
		return BrokerChat{}, err
	}
	return BrokerChat{
		r: r.records, id: r.id, reading: new(atomic.Bool),
	}, nil
}

type Incoming struct{ waiting <-chan relayResult }

func (i Incoming) Wait() (BrokerChat, error) {
	if i.waiting != nil {
		if result, ok := <-i.waiting; ok {
			return result.chat, result.err
		}
	}
	return BrokerChat{}, ErrState
}

func (a *Application) OfferRelay(
	ctx context.Context, target engine.RelayTarget,
	deployment attest.PublicIdentity, expiry uint64,
	ready func(uint64, func() (string, error)),
) (BrokerChat, error) {
	ch, err := a.relay.offer(ctx, target, deployment,
		attest.PublicIdentity{}, expiry, a.verify, nil,
		func(end uint64, share func() (string, error)) error {
			ready(end, share)
			return nil
		})
	if err != nil {
		return BrokerChat{}, err
	}
	return Incoming{ch}.Wait()
}

func (a *Application) Redeem(
	ctx context.Context, target engine.RelayTarget,
	deployment attest.PublicIdentity, link string,
) (BrokerChat, error) {
	return a.relay.redeem(ctx, target, deployment, attest.PublicIdentity{},
		link, a.verify)
}
