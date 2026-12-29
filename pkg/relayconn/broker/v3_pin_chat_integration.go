//go:build kamune_v3_integration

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
type pinChatV3 struct {
	v3Redacted
	p              *pinnedV3
	h              *v3Handle
	q              peer.V3TestPeerOrder
	ctx            context.Context
	terminal       error // written only by the watcher, read after watched closes
	begin, watched chan struct{}
	claimed        atomic.Bool
}

func (p *pinnedV3) issueChat(
	ctx context.Context, peers peer.V3TestBrokerPeers, expiry uint64,
	expected attest.PublicIdentity, verify peer.V3TestBrokerVerifier,
) (*pinChatV3, error) {
	o := p.owner
	o.c.mu.Lock()
	a, err := p.authorityLocked()
	service := o.service
	if err == nil && (p.run == nil || o.role != v3Listen) {
		err = errV3Association
	}
	if err == nil && o.full() {
		err = errV3Limit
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
	return p.registerChat(ctx, q, order, peer.V3TestBrokerListen)
}

func (d *pinDriverV3) redeemChat(
	ctx context.Context, peers peer.V3TestBrokerPeers, target engine.V3TestBrokerTarget,
	deployment, expected attest.PublicIdentity, link string, verify peer.V3TestBrokerVerifier,
) (*pinChatV3, error) {
	if d.role != engine.V3TestDial || target.Role != d.role {
		return nil, errV3Association
	}
	q, setup, order, err := peers.Redeem(ctx, target, deployment, expected, link, verify)
	if err != nil {
		return nil, err
	}
	defer order.Close()
	return d.redeemOrder(ctx, q, setup, order)
}

func (d *pinDriverV3) redeemOrder(
	ctx context.Context, q peer.V3TestPeerOrder,
	setup engine.V3TestBrokerSetup, order engine.V3TestBrokerOrder,
) (*pinChatV3, error) {
	p, question, err := d.connect(ctx, setup)
	if err != nil {
		question.Cancel()
		q.Cancel()
		return nil, err
	}
	var chat *pinChatV3
	if err = p.automate(); err == nil {
		chat, err = p.registerChat(ctx, q, order, peer.V3TestBrokerDial)
	}
	if err != nil {
		q.Cancel()
		p.close()
		_ = d.endpoint.Close()
		return nil, err
	}
	return chat, nil
}

func (p *pinnedV3) registerChat(
	caller context.Context, q peer.V3TestPeerOrder, order engine.V3TestBrokerOrder, role peer.V3TestBrokerRole,
) (*pinChatV3, error) {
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
	k := &pinChatV3{p: p, q: q, ctx: ctx, begin: make(chan struct{}), watched: make(chan struct{})}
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
func (k *pinChatV3) start(order engine.V3TestBrokerOrder) error {
	ref, _ := order.Attempt()
	h, err := k.p.startOrder(k.ctx, &order, 0, ref)
	k.h = h
	return err
}

// Even if the caller never starts a handshake, a canceled, terminal or
// expired registration releases its peer ticket. One watcher per bounded
// pending order, joined before launch, independent of peer verification.
func (k *pinChatV3) watch() {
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
			cause = errV3Closed
		}
		break
	}
	if k.claimed.CompareAndSwap(false, true) {
		k.terminal = cause
		k.drop()
	}
}

func (k *pinChatV3) drop() {
	k.q.Cancel()
	_ = k.p.owner.cancel(k.h)
	if k.p.driver.role == engine.V3TestDial {
		_ = k.p.driver.endpoint.Close()
	}
}

func (k *pinChatV3) cancel() {
	k.q.Cancel()
	<-k.watched
}

func (k *pinChatV3) share() (string, uint64, error) {
	if err := k.q.Check(k.h.peerOrder, peer.V3TestBrokerListen); err != nil {
		return "", 0, err
	}
	return k.p.share(k.h)
}

func (k *pinChatV3) launch(side byte) (*pinLaunchV3, peer.V3TestBrokerMatch, error) {
	var zero peer.V3TestBrokerMatch
	if !k.claimed.CompareAndSwap(false, true) {
		<-k.watched
		if k.terminal != nil {
			return nil, zero, k.terminal
		}
		return nil, zero, errV3Association
	}
	close(k.begin)
	<-k.watched
	if err := k.p.await(k.ctx, k.h, false); err != nil {
		k.drop()
		return nil, zero, err
	}
	role := peer.V3TestBrokerListen
	if side == v3Dial {
		role = peer.V3TestBrokerDial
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

func (k *pinChatV3) accept(paths *pinPathsV3) (peer.V3TestBrokerChat, error) {
	if !paths.owns(k.p) {
		return peer.V3TestBrokerChat{}, errV3Association
	}
	a, m, err := k.launch(v3Listen)
	if err != nil {
		return peer.V3TestBrokerChat{}, err
	}
	release := sync.OnceFunc(a.done)
	defer release()
	defer k.q.Cancel()
	start := time.Now()
	install := func(ctx context.Context, bound peer.V3TestBrokerMatch) (udppath.BrokerSlot, error) {
		defer release()
		return paths.kick(ctx, a, bound, start)
	}
	return k.q.Accept(paths.listener, m, a.v.response.peer, a.v.until, install)
}

func (k *pinChatV3) dial() (peer.V3TestBrokerChat, error) {
	var zero peer.V3TestBrokerChat
	if k.p.driver.role != engine.V3TestDial {
		return zero, errV3Association
	}
	a, m, err := k.launch(v3Dial)
	if err != nil {
		return zero, err
	}
	release := sync.OnceFunc(a.done)
	defer release()
	defer k.q.Cancel()
	open := func(ctx context.Context, bound peer.V3TestBrokerMatch) (peer.V3TestBrokerStream, error) {
		defer release()
		handoff, err := a.dialTo(ctx, bound)
		if err != nil {
			return peer.V3TestBrokerStream{}, err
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
