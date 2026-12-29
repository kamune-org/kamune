//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/pkg/attest"
)

// The selected directions are local permissions. A single standing
// listener handles both New and all stable waits for this selection.
type relayRoute struct {
	routingSecret
	registered   func()
	cancel       context.CancelFunc
	local        *relayPeers
	verify       V3TestBrokerVerifier
	waiting      chan struct{}
	results      chan relayResult
	ctx          context.Context
	choice       retrySelection
	create, join engine.V3TestRelaySelection
}

type relayDirections struct{ listen, dial bool }

func (b *relayPeers) selectRelay(
	ctx context.Context, expected attest.PublicIdentity,
	target engine.V3TestRelayTarget, enable relayDirections,
	verify V3TestBrokerVerifier,
) (*relayRoute, error) {
	r, err := b.chooseRelay(ctx, expected, target, enable, verify, true)
	if err == nil && enable.listen {
		go r.serve()
	}
	return r, err
}

// Choose permissions without opening a service leg. A one-shot
// reconnect listener never accepts unrelated New requests.
func (b *relayPeers) chooseRelay(
	ctx context.Context, expected attest.PublicIdentity,
	target engine.V3TestRelayTarget, enable relayDirections,
	verify V3TestBrokerVerifier, allowNew bool,
) (*relayRoute, error) {
	if _, ok := ctx.Deadline(); !ok || verify == nil ||
		!enable.listen && !enable.dial {
		return nil, ErrRouting
	}
	o := b.peers.owner
	pin, err := b.peers.pins.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	r := &relayRoute{local: b, verify: verify}
	r.ctx, r.cancel = context.WithCancel(ctx)
	if err = r.selectDirections(pin, expected, target, enable); err != nil {
		r.cancel()
		return nil, err
	}
	if enable.listen {
		l, err := o.selectListener(r.choice, allowNew)
		if err != nil {
			r.cancel()
			return nil, err
		}
		r.choice = l.choice
		r.results = make(chan relayResult)
		r.waiting = make(chan struct{}, 1)
	}
	go func() {
		select {
		case <-r.ctx.Done():
		case <-r.choice.owner:
		case <-r.choice.epoch:
		}
		r.close()
	}()
	return r, nil
}

func (r *relayRoute) selectDirections(
	pin peerpin.Revision, expected attest.PublicIdentity,
	target engine.V3TestRelayTarget, enable relayDirections,
) error {
	b := r.local
	o := b.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if err := o.checkBrokerPin(pin, expected); err != nil {
		return err
	}
	s := retrySelection{pins: b.peers.pins, pin: pin, service: viaRelay,
		owner: o.brokerStop()}
	target.Automatic = true
	for _, mode := range []relaywire.Mode{relaywire.Create, relaywire.Join} {
		if mode == relaywire.Create && !enable.listen ||
			mode == relaywire.Join && !enable.dial {
			continue
		}
		target.Mode = mode
		p, err := b.peers.ledger.SelectRelay(r.ctx, b.services, pin, target)
		if err != nil {
			return err
		}
		id, before, epoch := p.Selection()
		if before.Remote != expected || s.epoch != nil &&
			(s.epoch != epoch || s.before != before || s.deployment != id) {
			return ErrRouting
		}
		s.epoch, s.before, s.deployment = epoch, before, id
		if mode == relaywire.Create {
			r.create, s.listen = p, r.ctx.Done()
		} else {
			r.join, s.dial = p, r.ctx.Done()
		}
	}
	r.choice = s
	return peerpin.CheckContext(r.ctx)
}

func (r *relayRoute) close() {
	r.cancel()
	if l := r.choice.shared; l != nil {
		l.retire()
	}
}

// Only the verified relay's record-zero callback gets a credential.
// Check the exact claimed attempt and session inside the owner book.
// Stable credentials never borrow a session root or disclose an ID.
func (r *relayRoute) credential(
	ctx context.Context, x *setup, id [32]byte,
) (relaywire.Token, error) {
	var zero relaywire.Token
	s := &r.choice
	service := relayService{deployment: s.deployment}
	want, err := s.deployment.RelayServiceID()
	if err != nil || id != want {
		return zero, ErrRouting
	}
	o := r.local.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if x.owner != o || x.pin != s.pin || !s.enabled(x.side) ||
		x.paired == nil || x.paired.epoch != s.epoch || x.paired.before != s.before {
		return zero, ErrRouting
	}
	if err = x.live(); err != nil {
		return zero, err
	}
	var token relayToken
	defer token.discard()
	p := x.paired.reconnect
	if p != nil && p.search != nil {
		q := p.search
		if q.prepared != x || q.selection != *s || q.clock.stage != findingRoute ||
			q.clock.side != x.side || !q.clock.current(p.ticket) ||
			x.side == dialer && o.held[sessionID(q.loss.prior.Requested)] != x {
			return zero, ErrRouting
		}
		if q.clock.phase == poolPhase {
			err = o.edit(s.pin, func(l *peerstate.Ledger) error {
				return l.Decide(o.clock, o.now, func(d *peerstate.Decision) error {
					prior := q.loss.prior
					mode, err := d.Request(prior)
					if err != nil {
						return err
					}
					entry := l.Sessions[prior.Requested]
					if mode == peerstate.Fallback || entry == nil ||
						entry.LastRole != localRole(x.side) {
						return ErrRouting
					}
					pool := relayPool{root: entry.Pool}
					defer pool.discard()
					token, err = pool.token(service, q.clock.index)
					return err
				})
			})
		}
	}
	if err == nil && (p == nil || p.search == nil ||
		p.search.clock.phase == stablePhase) {
		err = o.read(s.pin, func(l *peerstate.Ledger) error {
			rel := l.Peers[s.pin.Identity]
			if !x.paired.permits(rel) {
				return ErrPairStale
			}
			pair, err := newPairRoutes(s.before.Local, s.before.Remote, rel.Root[:])
			if err != nil {
				return err
			}
			defer pair.discard()
			token, err = pair.relay(service, x.side)
			return err
		})
	}
	if err != nil {
		return zero, err
	}
	if err = x.live(); err != nil {
		return zero, err
	}
	if err = peerpin.CheckContext(ctx); err != nil {
		return zero, err
	}
	return relaywire.Token{Value: token.value}, nil
}

func (r *relayRoute) open(
	ctx context.Context, x *setup,
) (relayCarrier, error) {
	pref, mode := r.join, relaywire.Join
	if x.side == listener {
		pref, mode = r.create, relaywire.Create
	}
	if !r.choice.enabled(x.side) {
		return relayCarrier{}, ErrRouting
	}
	setup, err := pref.Begin(ctx, mode)
	if err != nil {
		return relayCarrier{}, err
	}
	return r.local.connect(ctx, setup, func(
		wire context.Context, id [32]byte,
	) (relaywire.Token, error) {
		return r.credential(wire, x, id)
	})
}

func (r *relayRoute) newChat(
	ctx context.Context,
) (_ V3TestBrokerChat, err error) {
	return r.dialNew(ctx, true)
}

func (r *relayRoute) dialNew(
	ctx context.Context, deny bool,
) (_ V3TestBrokerChat, err error) {
	var zero V3TestBrokerChat
	s, b := r.choice, r.local
	if !s.enabled(dialer) {
		return zero, ErrRouting
	}
	x, err := b.setup(ctx, dialer, r.verify)
	if err != nil {
		return zero, err
	}
	q := &brokerPeerOrder{x: x, peers: b.peers, expected: s.before.Remote,
		verify: r.verify}
	defer func() { err = errors.Join(err, q.release()) }()
	end, _ := ctx.Deadline()
	x.owner.book.mu.Lock()
	x.plan.DenyFallback = deny
	x.paired = &pairedSetup{
		before: s.before, epoch: s.epoch, owner: s.owner, disabled: s.dial,
		caller: ctx.Done(), end: end,
	}
	if s.pin != x.pin || s.owner != x.owner.routeStop {
		err = ErrRouting
	} else {
		err = q.checkLocked(ctx, x.pin, q.expected)
	}
	x.owner.book.mu.Unlock()
	if err != nil {
		return zero, err
	}
	defer x.watchPaired()()
	//nolint:contextcheck // setup derives this child of ctx for revocation.
	w, err := r.open(x.ctx, x)
	if err != nil {
		return zero, err
	}
	return q.dialRelay(w, path{})
}

// Only a successful first forward frees a reusable listener slot.
// Transfer the first frame with its original timestamp. The next
// registration starts independently of peer verification or closure.
func (r *relayRoute) serve() {
	defer r.close()
	delay := 2 * time.Second
	for r.choice.shared.active() {
		err := r.waitForForward()
		if err == nil {
			delay = 2 * time.Second
			continue
		}
		if relayFailure(err, listener, time.Time{}) != searchTransport {
			r.choice.shared.retire()
			select {
			case r.results <- relayResult{err: err}:
			case <-r.ctx.Done():
			}
			return
		}
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(2*delay, 30*time.Second)
	}
}

func (r *relayRoute) waitForForward() error {
	b := r.local
	if err := b.acquire(r.ctx, r.verify); err != nil {
		return err
	}
	handed := false
	defer func() {
		if !handed {
			<-b.peers.pending
		}
	}()
	x, w, at, err := r.forward(false, time.Time{})
	if err != nil {
		return err
	}
	handed = true
	go func() {
		defer x.owner.drivers.Done()
		defer func() { <-b.peers.pending }()
		chat, _, err := r.attach(x, w, at)
		select {
		case r.results <- relayResult{chat, err}:
		case <-r.ctx.Done():
			chat.Interrupt()
		}
	}()
	return nil
}

// Transfer exactly one forward and its original timestamp. The caller
// already owns a pending slot and must finish the driver after attach.
func (r *relayRoute) forward(
	deny bool, cutoff time.Time,
) (*setup, relayCarrier, time.Time, error) {
	x, err := r.choice.shared.prepare(r.ctx, deny)
	if err != nil {
		return nil, relayCarrier{}, time.Time{}, err
	}
	if err = x.enter(); err != nil {
		_, cleanup := x.failRoute(searchTerminal)
		return nil, relayCarrier{}, time.Time{}, errors.Join(err, cleanup)
	}
	stop := x.watchPaired()
	w, at, err := r.receiveForward(x.ctx, x, cutoff)
	stop()
	if err != nil {
		if w.V3TestConn != nil {
			_ = w.Close()
		}
		_, cleanup := x.failRoute(searchTerminal)
		x.owner.drivers.Done()
		if cleanup != nil {
			return nil, relayCarrier{}, time.Time{}, errors.Join(err, cleanup)
		}
		return nil, relayCarrier{}, time.Time{}, err
	}
	return x, w, at, nil
}

func (r *relayRoute) receiveForward(
	ctx context.Context, x *setup, cutoff time.Time,
) (relayCarrier, time.Time, error) {
	if !cutoff.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, cutoff)
		defer cancel()
	}
	w, err := r.open(ctx, x)
	var at time.Time
	if err == nil {
		select {
		case r.waiting <- struct{}{}:
		default:
		}
		if r.registered != nil {
			r.registered()
		}
		at, err = w.Accept(ctx)
	}
	return w, at, err
}

func (r *relayRoute) attach(
	x *setup, w relayCarrier, at time.Time,
) (V3TestBrokerChat, retryDecision, error) {
	q := brokerPeerOrder{x: x, peers: r.local.peers, expected: x.pin.Identity,
		verify: r.verify}
	from := relayJoin
	if x.side == listener {
		from = relayForward
	}
	result, next, err := x.reconnectPeer(reconnectPath{
		wire: w, pool: r.local.pool, from: from, at: at, verify: w.verify(q.compare),
	})
	if err != nil {
		return V3TestBrokerChat{}, next, err
	}
	return w.chat(result), next, nil
}
