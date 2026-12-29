package peer

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// A port belongs to one verified signing scope. Only the test bridge
// connects it to the sealed or incognito engine. The callbacks never
// run caller code. All ledger references expire on return.
type ledgerPort interface {
	Claim(peercred.Key, *peerpin.Scope) error
	Read(*peerpin.Revision, func(*peerstate.Ledger) error) error
	Apply(*peerpin.Revision, func(*peerstate.Ledger) error) error
}

var ErrOwnerUnavailable = errors.New("peer owner needs a validated reopen")

// book.mu serializes the pairing coordinator, session reservations,
// check dispositions, publication and terminal transitions. Lock order
// is book, affected connections, then store. Never wait on a carrier.
type localOwner struct {
	port      ledgerPort
	pins      peerpin.Owner
	fault     error
	book      *pairBook
	clock     *peerstate.Clock
	now       func() time.Time
	links     map[sessionID]*localLink
	drops     map[sessionID]*droppedChat
	listeners *sharedWaits
	pending   map[*setup]struct{}
	held      map[sessionID]*setup
	replaced  map[sessionID]peerstate.Replacement
	drained   chan struct{}
	routeStop chan struct{}
	drivers   sync.WaitGroup
	chats     sync.WaitGroup
	stopped   bool
}

// Keep the original handle through detach for a selected, mutually
// confirmed attempt. There is at most one slot per retained session.
// No retired entry retains a connection, exporter or routing root.
type localLink struct {
	record   *recordState
	handle   peerstate.Handle
	revision peerstate.PairRevision
	intent   attachment
}

func newLocalOwner(
	ctx context.Context, key peercred.Key, pins peerpin.Owner,
	port ledgerPort, budget time.Duration,
) (*localOwner, error) {
	if pins == nil || port == nil || budget <= 0 {
		return nil, ErrState
	}
	pin, err := pins.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !pin.ValidFor(key) {
		return nil, ErrPinChanged
	}
	if err := port.Claim(key, pin.Scope); err != nil {
		return nil, err
	}
	o := &localOwner{
		port: port, pins: pins, now: time.Now,
		links:    make(map[sessionID]*localLink),
		drops:    make(map[sessionID]*droppedChat),
		held:     make(map[sessionID]*setup),
		pending:  make(map[*setup]struct{}),
		replaced: make(map[sessionID]peerstate.Replacement),
	}
	o.book = &pairBook{owner: o, key: key, scope: pin.Scope, budget: budget}
	err = port.Apply(nil, func(l *peerstate.Ledger) error {
		if l.Local != key.Identity() {
			return ErrPinChanged
		}
		c, err := peerstate.NewClock(o.now(), l.Floor)
		if err != nil || l.Uncertain {
			l.Uncertain = true
			return nil
		}
		o.clock = c
		// Journal time faults and known expiry before admitting work.
		// A failed clock must still permit offline revocation.
		err = l.Decide(c, o.now, nil)
		if err != nil && !errors.Is(err, peerstate.ErrTime) {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return o, nil
}

func (o *localOwner) available() error {
	if o.fault != nil {
		return o.fault
	}
	if o.stopped {
		return ErrShutdown
	}
	if !o.book.key.SameActive(o.book.key) {
		return o.fence(ErrPinChanged)
	}
	return nil
}

// Called under the book lock. Published route decisions cannot acquire
// this lock while checking a broker writer. Stop them synchronously.
func (o *localOwner) stopRoutes() {
	clear(o.drops)
	if o.listeners != nil {
		o.listeners.invalidate(attest.PublicIdentity{}, true)
	}
	if o.routeStop != nil {
		close(o.routeStop)
		o.routeStop = nil
	}
}

// A failed journal must fence the owner before deferred cancellation
// can touch a marker. Only a new validated open can supply a new owner.
func (o *localOwner) fence(cause error) error {
	if o.fault == nil {
		o.stopRoutes()
		o.fault = errors.Join(ErrOwnerUnavailable, cause)
		for x := range o.pending {
			x.cancel()
		}
	}
	return o.fault
}

// Maintenance, including a verified mismatch, must outlive cancellation.
// Check operation context inside fn at the serialized decision. An
// operation refusal is independent of a storage failure. A failed write
// never returns a provisional grant to a caller.
func (o *localOwner) edit(
	pin peerpin.Revision, fn func(*peerstate.Ledger) error,
) error {
	if err := o.available(); err != nil {
		return err
	}
	var result error
	err := o.port.Apply(&pin, func(l *peerstate.Ledger) error {
		result = fn(l)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrPinChanged) {
			return err
		}
		return o.fence(err)
	}
	return result
}

func (o *localOwner) read(
	pin peerpin.Revision, fn func(*peerstate.Ledger) error,
) error {
	if err := o.available(); err != nil {
		return err
	}
	var result error
	err := o.port.Read(&pin, func(l *peerstate.Ledger) error {
		result = fn(l)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrPinChanged) {
			return err
		}
		return o.fence(err)
	}
	return result
}

func (o *localOwner) decide(
	pin peerpin.Revision, fn func(*peerstate.Decision) error,
) error {
	return o.edit(pin, func(l *peerstate.Ledger) error {
		return l.Decide(o.clock, o.now, fn)
	})
}

func revision(
	l *peerstate.Ledger, id attest.PublicIdentity,
) peerstate.PairRevision {
	if r := l.Peers[id]; r != nil {
		return r.PairRevision
	}
	return peerstate.PairRevision{PairID: peerstate.PairID{
		Local: l.Local, Remote: id, Version: peerstate.Version,
	}}
}

func localRole(side role) peerstate.Role {
	switch side {
	case dialer:
		return peerstate.Dialer
	case listener:
		return peerstate.Listener
	default:
		return 0
	}
}
