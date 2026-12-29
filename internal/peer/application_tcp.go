//go:build !kamune_v3_profile || kamune_v3_integration

package peer

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Read-only presentation facts. A session ID is never a selector.
type Attachment struct {
	Peer      attest.PublicIdentity
	ID        string
	Contact   peerpin.Contact
	Continued bool
	Paired    bool
	Recovery  bool
}

func (c BrokerChat) Attachment() (Attachment, error) {
	if c.r.recordState == nil {
		return Attachment{}, ErrRetired
	}
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	a := c.r.attached
	if c.r.out == nil || c.id != a.id {
		return Attachment{}, ErrRetired
	}
	return Attachment{ID: string(a.id), Contact: a.pin.Contact,
		Peer: a.pin.Identity, Recovery: a.result.outcome == recovery,
		Continued: a.result.outcome == continued,
		Paired: a.result.generation != (generation{}) &&
			a.result.generation == a.req.generation}, nil
}

func (c BrokerChat) Done() <-chan struct{} {
	if c.r.recordState == nil {
		return nil
	}
	return c.r.done
}

// Capabilities transfers ownership of a detached discovery snapshot.
func (c BrokerChat) Capabilities() (Capabilities, error) {
	if c.r.recordState == nil {
		return Capabilities{}, ErrRetired
	}
	v, err := c.r.features()
	if err != nil {
		return Capabilities{}, err
	}
	return Capabilities{
		Local: offers(v.local), Remote: offers(v.remote),
		Selected: v.selected, RemoteSpent: v.remoteSpent,
	}, nil
}

func (c BrokerChat) Disconnect() error {
	if c.r.recordState == nil {
		return ErrRetired
	}
	return c.r.send(closeChat, nil)
}

// Only the actual loss of this attachment can spend its single
// reconnect opportunity. No callback can supply a prior ID or refresh
// an owner from a later attachment. No discovery budget after reopen.
func (a *Application) loss(
	ctx context.Context, c BrokerChat, take bool,
) (*droppedChat, error) {
	cause, err := c.r.dropCause()
	if err != nil || cause != searchTransport {
		return nil, ErrRouting
	}
	if err = c.r.waitForEnd(ctx, retrySelection{}); err != nil {
		return nil, err
	}
	b := a.relay.peers
	o := b.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	d := o.drops[c.id]
	if d == nil || d.done != c.r.done {
		return nil, peerstate.ErrOwner
	}
	pin, err := b.pins.Snapshot(ctx)
	if err != nil || pin != d.pin {
		return nil, errors.Join(ErrPinChanged, err)
	}
	if !take {
		return d, nil
	}
	return o.takeDrop(c.id, c.r)
}

func (a *Application) Retryable(
	ctx context.Context, c BrokerChat,
) bool {
	_, err := a.loss(ctx, c, false)
	return err == nil
}

// A selected direct listener authorizes exactly one New or the original
// request. Generation disagreement still reaches the durable comparison
// before any request constraint can reject it.
func (x *setup) selectDirect(loss *droppedChat) error {
	o := x.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if err := x.live(); err != nil {
		return err
	}
	x.selectedDirect = true
	if loss == nil {
		return nil
	}
	if x.pin != loss.pin {
		return ErrPinChanged
	}
	deny := x.plan.DenyFallback
	x.plan.Prior = loss.prior
	x.plan.DenyFallback = deny || loss.prior.DenyFallback
	id := sessionID(x.plan.Requested)
	err := o.decide(x.pin, func(d *peerstate.Decision) error {
		_, err := d.Request(x.plan.Prior)
		return x.checkPrior(d, err)
	})
	if err == nil && x.side == dialer {
		o.held[id] = x
	}
	return err
}

func (a *Application) tcpAttempt(
	ctx context.Context, ln *net.TCPListener, addr string,
	loss *droppedChat, deny bool,
) (directResult, error) {
	p := a.direct()
	side := dialer
	if ln != nil {
		side = listener
	}
	x, err := a.relay.peers.owner.beginFor(ctx, side, "", deny, p.pins)
	if err != nil {
		return directResult{}, err
	}
	if err = a.relay.choice.bind(x); err != nil {
		return directResult{}, errors.Join(err, x.abandon())
	}
	if x.explicit != nil {
		opts := x.checkOptions()
		p.approve, p.recovery, p.recheck = opts.approve, opts.recovery, opts.recheck
	}
	if err = x.selectDirect(loss); err != nil {
		return directResult{}, errors.Join(err, x.abandon())
	}
	if ln == nil {
		end, _ := ctx.Deadline()
		return x.dial(addr, p, end)
	}
	w := &directWait{setup: x, pool: a.tcp, options: p}
	//nolint:contextcheck // Also wake Accept on contact invalidation.
	stop := context.AfterFunc(x.ctx, func() { _ = ln.Close() })
	conn, err := ln.AcceptTCP()
	stop()
	if err != nil {
		return directResult{}, errors.Join(err, w.cancel())
	}
	return w.accept(conn, time.Now())
}

func retryTCP(err error) bool {
	// Driver cleanup may join an independent failure. Retry only an
	// unambiguous transient error, never an enclosed verifier failure.
	for {
		group, ok := err.(interface{ Unwrap() []error })
		if !ok || len(group.Unwrap()) != 1 {
			break
		}
		err = group.Unwrap()[0]
	}
	//nolint:errorlint // Only the exact busy outcome authorizes a retry.
	return err == peerstate.ErrBusy || transportError(err)
}

// TCP is explicitly arranged. Never open a service, infer a new
// address, change roles or turn a failed continuation into New.
func (a *Application) OpenTCP(
	ctx context.Context, ln *net.TCPListener, addr string,
	previous *BrokerChat, deny bool,
) (BrokerChat, error) {
	var zero BrokerChat
	if ln != nil {
		defer func() { _ = ln.Close() }()
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, ErrState
	}
	var loss *droppedChat
	if previous != nil {
		if a.relay.choice != nil || previous.r.recordState == nil {
			return zero, ErrRouting
		}
		wire, ok := previous.r.wire.(stream)
		if _, tcp := wire.Conn.(*net.TCPConn); !ok || !tcp {
			return zero, ErrRouting
		}
		var err error
		loss, err = a.loss(ctx, *previous, true)
		if err != nil {
			return zero, err
		}
	}
	for {
		if err := peerpin.CheckContext(ctx); err != nil {
			return zero, err
		}
		r, err := a.tcpAttempt(ctx, ln, addr, loss, deny)
		if err == nil || loss == nil || !retryTCP(err) {
			return applicationChat(r, err)
		}
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-time.After(250*time.Millisecond + rand.N(50*time.Millisecond+1)):
		}
	}
}
