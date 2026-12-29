//go:build !kamune_v3_profile || kamune_v3_integration

package broker

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peer"
	"github.com/kamune-org/kamune/internal/udppath"
	"github.com/kamune-org/kamune/pkg/attest"
)

// The peer owner retains its verifier and contact revision. Only its
// opaque local order identity travels through the broker registration.
type pinChat struct {
	redacted
	p              *pinned
	h              *registrationHandle
	q              peer.PeerOrder
	ctx            context.Context
	terminal       error // written only by the watcher, read after watched closes
	begin, watched chan struct{}
	claimed        atomic.Bool
}

func (p *pinned) issueChat(
	ctx context.Context, peers peer.BrokerPeers, expiry uint64,
	expected attest.PublicIdentity, verify peer.BrokerVerifier,
) (*pinChat, error) {
	o := p.owner
	o.c.mu.Lock()
	a, err := p.authorityLocked()
	service := o.service
	if err == nil && (p.run == nil || o.role != roleListen) {
		err = errAssociation
	}
	if err == nil && o.full() {
		err = errLimit
	}
	o.c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	q, order, err := peers.Issue(ctx, a.auth, a.channel, service, expiry, expected, verify)
	if err != nil {
		return nil, err
	}
	defer order.Close()
	return p.registerChat(ctx, q, order, peer.BrokerListen)
}

func (d *pinDriver) redeemChat(
	ctx context.Context, peers peer.BrokerPeers, target engine.BrokerTarget,
	deployment, expected attest.PublicIdentity, link string,
	verify peer.BrokerVerifier,
) (*pinChat, error) {
	if d.role != engine.Dial || target.Role != d.role {
		return nil, errAssociation
	}
	q, setup, order, err := peers.Redeem(ctx, target, deployment, expected, link, verify)
	if err != nil {
		return nil, err
	}
	defer order.Close()
	return d.redeemOrder(ctx, q, setup, order)
}

func (d *pinDriver) redeemOrder(
	ctx context.Context, q peer.PeerOrder,
	setup engine.BrokerSetup, order engine.BrokerOrder,
) (*pinChat, error) {
	p, question, err := d.connect(ctx, setup)
	if err != nil {
		question.Cancel()
		q.Cancel()
		return nil, err
	}
	var chat *pinChat
	if err = p.automate(); err == nil {
		chat, err = p.registerChat(ctx, q, order, peer.BrokerDial)
	}
	if err != nil {
		q.Cancel()
		p.close()
		_ = d.endpoint.Close()
		return nil, err
	}
	return chat, nil
}

func (p *pinned) registerChat(
	caller context.Context, q peer.PeerOrder,
	order engine.BrokerOrder, role peer.BrokerRole,
) (*pinChat, error) {
	ref, _ := order.Attempt()
	if err := q.Check(ref, role); err != nil {
		q.Cancel()
		return nil, err
	}
	ctx, err := q.PendingContext()
	if err != nil {
		q.Cancel()
		return nil, err
	}
	k := &pinChat{
		p: p, q: q, ctx: ctx,
		begin: make(chan struct{}), watched: make(chan struct{}),
	}
	if err := k.start(order); err != nil {
		q.Cancel()
		return nil, err
	}
	o := p.owner
	o.c.mu.Lock()
	_, err = p.authorityLocked()
	if err == nil {
		err = caller.Err()
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		p.jobs.Go(k.watch)
	}
	o.c.mu.Unlock()
	if err != nil {
		k.drop()
		return nil, err
	}
	return k, nil
}

// The setup child also cancels a registration blocked in the writer
// when its local peer owner shuts down.
func (k *pinChat) start(order engine.BrokerOrder) error {
	ref, _ := order.Attempt()
	h, err := k.p.startOrder(k.ctx, &order, 0, ref)
	k.h = h
	return err
}

// Even if the caller never starts a handshake, a canceled, terminal or
// expired registration releases its peer ticket. One watcher per bounded
// pending order, joined before launch, independent of peer verification.
func (k *pinChat) watch() {
	defer close(k.watched)
	var cause error
	for {
		state, err := k.p.owner.status(k.h)
		if err != nil {
			cause = err
			break
		}
		if cause = state.terminalError(); cause != nil {
			break
		}
		select {
		case <-k.begin:
			return
		case <-state.changed:
			continue
		case <-k.ctx.Done():
			cause = k.ctx.Err()
		case <-k.p.life.Done():
			cause = errClosed
		}
		break
	}
	if k.claimed.CompareAndSwap(false, true) {
		k.terminal = cause
		k.drop()
	}
}

func (k *pinChat) drop() {
	k.q.Cancel()
	_ = k.p.owner.cancel(k.h)
	if k.p.driver.role == engine.Dial {
		_ = k.p.driver.endpoint.Close()
	}
}

func (k *pinChat) cancel() {
	k.q.Cancel()
	<-k.watched
}

func (k *pinChat) share() (string, uint64, error) {
	if err := k.q.Check(k.h.peerOrder, peer.BrokerListen); err != nil {
		return "", 0, err
	}
	return k.p.share(k.h)
}

func (k *pinChat) launch(side byte) (*pinLaunch, peer.BrokerMatch, error) {
	var zero peer.BrokerMatch
	if !k.claimed.CompareAndSwap(false, true) {
		<-k.watched
		if k.terminal != nil {
			return nil, zero, k.terminal
		}
		return nil, zero, errAssociation
	}
	close(k.begin)
	<-k.watched
	if err := k.p.await(k.ctx, k.h, false); err != nil {
		k.drop()
		return nil, zero, err
	}
	role := peer.BrokerListen
	if side == roleDial {
		role = peer.BrokerDial
	}
	if err := k.q.Check(k.h.peerOrder, role); err != nil {
		k.drop()
		return nil, zero, err
	}
	a, err := k.p.launchFor(k.ctx, k.h, side, k.h.peerOrder)
	if err != nil {
		k.drop()
		return nil, zero, err
	}
	m, err := a.invitation()
	if err != nil {
		a.done()
		k.drop()
		return nil, zero, err
	}
	return a, m, nil
}

func (k *pinChat) accept(paths *pinPaths) (peer.BrokerChat, error) {
	if !paths.owns(k.p) {
		return peer.BrokerChat{}, errAssociation
	}
	a, m, err := k.launch(roleListen)
	if err != nil {
		return peer.BrokerChat{}, err
	}
	release := sync.OnceFunc(a.done)
	defer release()
	defer k.q.Cancel()
	start := time.Now()
	install := func(
		ctx context.Context, bound peer.BrokerMatch,
	) (udppath.BrokerSlot, error) {
		defer release()
		return paths.kick(ctx, a, bound, start)
	}
	return k.q.Accept(paths.listener, m, a.v.response.peer, a.v.until, install)
}

func (k *pinChat) dial() (peer.BrokerChat, error) {
	var zero peer.BrokerChat
	if k.p.driver.role != engine.Dial {
		return zero, errAssociation
	}
	a, m, err := k.launch(roleDial)
	if err != nil {
		return zero, err
	}
	release := sync.OnceFunc(a.done)
	defer release()
	defer k.q.Cancel()
	open := func(
		ctx context.Context, bound peer.BrokerMatch,
	) (peer.BrokerStream, error) {
		defer release()
		handoff, err := a.dialTo(ctx, bound)
		if err != nil {
			return peer.BrokerStream{}, err
		}
		return handoff.open()
	}
	chat, err := k.q.Dial(m, a.v.response.peer, open)
	if err != nil {
		_ = k.p.driver.endpoint.Close()
		return zero, err
	}
	return chat, nil
}
