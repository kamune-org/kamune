//go:build kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// One explicitly enabled stable dial direction. This preference holds
// neither a service grant nor a right to start a search on its own.
type V3TestBrokerDialChoice struct {
	routingSecret
	choice *brokerDialChoice
}

type brokerDialChoice struct {
	routingSecret
	*brokerPreference
	local V3TestBrokerPeers
	pref  engine.V3TestBrokerPreference
	route retrySelection
}

func (p V3TestBrokerPeers) SelectBrokerDial(
	ctx context.Context, expected attest.PublicIdentity,
	target engine.V3TestBrokerTarget,
) (V3TestBrokerDialChoice, error) {
	return p.brokerChoice(ctx, expected, target, nil, false)
}

func (p V3TestBrokerPeers) brokerChoice(
	ctx context.Context, expected attest.PublicIdentity,
	target engine.V3TestBrokerTarget, origin *engine.V3TestBrokerOrigin,
	listen bool,
) (V3TestBrokerDialChoice, error) {
	var zero V3TestBrokerDialChoice
	b := p.peers
	if !testing.Testing() || b == nil || !b.pairing ||
		expected == (attest.PublicIdentity{}) {
		return zero, ErrRouting
	}
	o := b.owner
	pin, err := b.pins.Snapshot(ctx)
	if err != nil {
		return zero, err
	}
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if err := o.checkBrokerPin(pin, expected); err != nil {
		return zero, err
	}
	var pref engine.V3TestBrokerPreference
	if origin == nil && listen {
		if target.Role != engine.V3TestListen {
			return zero, ErrRouting
		}
		pref, err = b.ledger.SelectPairedBroker(ctx, b.brokers, pin, target)
	} else if origin == nil {
		pref, err = b.ledger.SelectBrokerDial(ctx, b.brokers, pin, target)
	} else {
		pref, err = b.ledger.SelectBrokerResume(ctx, b.brokers, pin, *origin, listen)
	}
	if err != nil {
		return zero, err
	}
	deployment, before, epoch := pref.Selection()
	pos, err := pairOrder(before.Local, before.Remote)
	if err != nil || (pos == pairLo) != listen || before.Remote != expected {
		return zero, ErrRouting
	}
	enabled := &brokerPreference{disabled: make(chan struct{})}
	s := retrySelection{
		pins:  b.pins,
		owner: o.brokerStop(), epoch: epoch, dial: enabled.disabled,
		deployment: deployment, pin: pin, before: before, service: viaBroker,
	}
	if listen {
		s.listen, s.dial = enabled.disabled, nil
	}
	return V3TestBrokerDialChoice{choice: &brokerDialChoice{
		brokerPreference: enabled, local: p, pref: pref, route: s,
	}}, nil
}

func (r V3TestBrokerDialChoice) Close() {
	if c := r.choice; c != nil {
		c.stop.Do(func() { close(c.disabled) })
	}
}

// Counts describe the finished search. They cannot restart it.
type V3TestBrokerDialReport struct {
	Attempts, Busy, Transient int
	Attached                  bool
}

// Count backoff and setup against both the owner drain and the same
// caller admission slot. Shutdown cannot miss the gap between attempts.
func (c *brokerDialChoice) enter(ctx context.Context, side role) error {
	o := c.local.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if err := peerpin.CheckContext(ctx); err != nil {
		return err
	}
	if err := o.checkBrokerPin(c.route.pin, c.route.before.Remote); err != nil {
		return err
	}
	if !c.route.enabled(side) || c.route.owner != o.routeStop {
		return ErrRouting
	}
	o.drivers.Add(1)
	return nil
}

// Only the peer owner retains the interrupted session, historical
// role and fallback choice. Every service attempt gets a fresh setup.
func (r V3TestBrokerDialChoice) Dial(
	ctx context.Context, previous V3TestBrokerChat, deny bool,
	verify V3TestBrokerVerifier, connect V3TestBrokerConnect,
) (V3TestBrokerChat, V3TestBrokerDialReport, error) {
	var zero V3TestBrokerChat
	var report V3TestBrokerDialReport
	c := r.choice
	if c == nil || connect == nil {
		return zero, report, ErrAssociation
	}
	if err := c.local.acquire(ctx, verify); err != nil {
		return zero, report, err
	}
	b := c.local.peers
	if err := c.enter(ctx, dialer); err != nil {
		<-b.pending
		return zero, report, err
	}
	defer b.owner.drivers.Done()
	defer func() { <-b.pending }()
	q, d, err := previous.search(ctx, b.owner, c.route, deny)
	if err != nil {
		return zero, report, err
	}
	for {
		switch d.action {
		case retryEnterStable, retryWait:
		case retryBusy:
			report.Busy++
		case retrySameRoute:
			report.Transient++
		default:
			if err == nil {
				err = ErrRouting
			}
			return zero, report, err
		}
		if wait := q.awaitDial(d.ticket); wait != nil {
			q.stopQueued(d.ticket)
			return zero, report, errors.Join(err, wait)
		}
		x, cutoff, next, failure := q.prepare(ctx, d.ticket, c.route)
		if failure != nil {
			return zero, report, errors.Join(err, failure)
		}
		if x == nil {
			d = next
			continue
		}
		report.Attempts++
		driver := brokerReconnect{x: x, local: c.local, verify: verify}
		var chat V3TestBrokerChat
		chat, d, err = driver.run(func(ctx context.Context) (reconnectPath, error) {
			return driver.trial(ctx, c, cutoff, connect)
		})
		if d.action == retryAttached {
			report.Attached = true
			return chat, report, err
		}
	}
}

// Sleep only until the original monotonic instant. The claim checks
// the clock, permission and owner again, including after store waits.
func (q *ownedSearch) awaitDial(t *retryTicket) error {
	o, r := q.owner, q.clock
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	for {
		if !r.current(t) || r.stage != queuedAttempt || r.side != dialer ||
			r.phase != stablePhase || !q.selection.enabled(dialer) {
			return ErrRouting
		}
		now := o.now()
		if err := q.policyAt(now); err != nil {
			return err
		}
		if !now.Before(r.phaseEnd) {
			return ErrDiscoveryDeadline
		}
		if now.Before(r.last) {
			return ErrRouting
		}
		if !now.Before(r.ready) {
			return nil
		}
		delay := min(r.ready.Sub(now), r.phaseEnd.Sub(now))
		if !q.until.IsZero() {
			delay = min(delay, q.until.Sub(now))
		}
		timer := time.NewTimer(delay)
		o.book.mu.Unlock()
		select {
		case <-q.caller:
		case <-q.selection.owner:
		case <-q.selection.epoch:
		case <-q.selection.dial:
		case <-timer.C:
		}
		timer.Stop()
		o.book.mu.Lock()
	}
}
