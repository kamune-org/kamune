package peer

import (
	"errors"
	"time"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Keep quiet chats checkpointed. Retirement closes done before any
// potentially blocking carrier close. A late tick must still prove
// ownership while holding the actual connection's retirement gate.
func (o *localOwner) watch(link *localLink, done <-chan struct{}) {
	ticker := time.NewTicker(peerstate.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			if err := o.refresh(link); err != nil {
				return
			}
		}
	}
}

func (o *localOwner) refresh(link *localLink) error {
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	if o.links[link.intent.id] != link || link.record == nil {
		return peerstate.ErrOwner
	}
	r := link.record
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.out == nil || r.attached != link.intent {
		return peerstate.ErrOwner
	}
	return o.edit(link.intent.pin, func(l *peerstate.Ledger) error {
		return l.Refresh(o.clock, o.now, link.handle)
	})
}

func (o *localOwner) detach(a attachment, why ending, end time.Time) {
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	link := o.links[a.id]
	if link == nil || link.intent != a || link.record == nil {
		return
	}
	_ = o.end(link, why, end)
}

func (o *localOwner) end(link *localLink, why ending, end time.Time) error {
	a := link.intent
	var drop *droppedChat
	err := o.edit(a.pin, func(l *peerstate.Ledger) error {
		if err := l.End(o.clock, o.now, link.handle, end, why != interrupted); err != nil {
			return err
		}
		if why == interrupted && o.drained == nil {
			drop = interruptedChat(l, link)
		}
		return nil
	})
	if err == nil && drop != nil {
		o.drops[a.id] = drop
	}
	if a.req.id != "" && a.req.id != a.id {
		o.replaced[a.req.id].Release()
		delete(o.replaced, a.req.id)
	}
	link.record = nil
	// A selected attempt can still save the pair after both proofs
	// and confirmations. Retain only its non-secret owner witness.
	p := o.book.slot(a.pin.Identity).selected
	if p == nil || p.link.bound != a || !p.mutual() {
		delete(o.links, a.id)
	}
	return err
}

// A local explicit close takes effect even when another write is
// blocked. Send a graceful indication only if the write queue is free.
// Queue, coordinator and record locks are released before wire I/O.
func (o *localOwner) disconnect(r records) error {
	queue := r.writeMu.TryLock()
	o.book.mu.Lock()
	r.mu.Lock()
	link := o.links[r.attached.id]
	if r.out == nil || link == nil || link.record != r.recordState {
		r.mu.Unlock()
		o.book.mu.Unlock()
		if queue {
			r.writeMu.Unlock()
		}
		return ErrRetired
	}
	err := o.end(link, localClose, time.Now())
	var raw []byte
	var cleanup func()
	if queue && err == nil {
		raw, cleanup, err = r.sealLocked(closeChat, nil)
	}
	if cleanup == nil {
		cleanup = r.retireLocked(localClose)
	}
	r.mu.Unlock()
	o.book.mu.Unlock()
	if queue {
		r.writeMu.Unlock()
	}
	if raw != nil {
		// A stalled peer cannot hold a drained scope open forever.
		if w, ok := r.wire.(interface{ SetWriteDeadline(time.Time) error }); ok {
			err = w.SetWriteDeadline(time.Now().Add(finishBudget))
			if err == nil {
				err = writeFrame(r.wire, raw)
				w := r.wire
				if leg, ok := w.(*reconnectLeg); ok {
					w = leg.carrier
				}
				if s, ok := w.(stream); ok && err == nil {
					s.lingerClose()
				}
			}
		} else {
			err = ErrState
		}
	}
	cleanup()
	return err
}

// Revoke an exact verified relationship even when offline. Serialize
// the commit with every affected record gate. Existing carrier I/O may
// already hold bytes. No new send or delivery may pass after commit.
func (o *localOwner) revoke(
	pin peerpin.Revision, before peerstate.PairRevision,
) error {
	return o.retireContact(pin, before, attest.PublicIdentity{}, func() error {
		return o.edit(pin, func(l *peerstate.Ledger) error {
			return l.Revoke(before)
		})
	})
}

func (o *localOwner) retireContact(
	pin peerpin.Revision, before peerstate.PairRevision,
	replacement attest.PublicIdentity, commit func() error,
) error {
	o.book.mu.Lock()
	if o.drained != nil {
		o.book.mu.Unlock()
		return ErrShutdown
	}
	if err := o.available(); err != nil {
		o.book.mu.Unlock()
		return err
	}
	if pin.Identity != before.Remote || pin.Scope != o.book.scope ||
		!pin.ValidFor(o.book.key) {
		o.book.mu.Unlock()
		return ErrPinChanged
	}
	var held []records
	for _, link := range o.links {
		if link.intent.pin.Identity == pin.Identity && link.record != nil {
			r := records{link.record}
			r.mu.Lock()
			held = append(held, r)
		}
	}
	err := commit()
	var cleanups []func()
	if err == nil || errors.Is(err, ErrOwnerUnavailable) {
		_ = o.book.invalidate(pin.Identity, nil)
		o.cancelPeer(pin.Identity, nil)
		if replacement != (attest.PublicIdentity{}) {
			for x := range o.pending {
				if x.pin.Contact == pin.Contact || x.candidate == pin.Identity ||
					x.candidate == replacement {
					x.cancel()
					x.release(false)
				}
			}
			delete(o.book.peers, pin.Identity)
			_ = o.book.invalidate(replacement, nil)
		}
		for id, link := range o.links {
			if link.intent.pin.Identity != pin.Identity {
				continue
			}
			prior := link.intent.req.id
			if prior != "" && prior != id {
				o.replaced[prior].Release()
				delete(o.replaced, prior)
			}
			delete(o.links, id)
		}
		for _, r := range held {
			cleanups = append(cleanups, r.retireLocked(interrupted))
		}
	}
	for _, r := range held {
		r.mu.Unlock()
	}
	o.book.mu.Unlock()
	for _, cleanup := range cleanups {
		cleanup()
	}
	return err
}

// Drain the private scope before closing its store. The caller owns
// the accepting socket. An unused ticket cannot revive the old scope.
// Wait outside all locks for drivers to resolve any verified difference
// and for racing retirements to record the original end and cause.
func (o *localOwner) shutdown() error {
	o.book.mu.Lock()
	if done := o.drained; done != nil {
		o.book.mu.Unlock()
		<-done
		return o.fault
	}
	o.stopRoutes()
	o.drained = make(chan struct{})
	for x := range o.pending {
		x.cancel()
	}
	o.book.mu.Unlock()
	o.drivers.Wait()

	o.book.mu.Lock()
	for x := range o.pending {
		// Only unused tickets remain. No driver armed a check.
		x.release(false)
	}
	for id := range o.book.peers {
		_ = o.book.invalidate(id, nil)
	}
	var cleanups []func()
	for _, link := range o.links {
		if link.record != nil {
			r := records{link.record}
			cleanups = append(cleanups, r.invalidate())
		}
	}
	o.book.mu.Unlock()
	for _, cleanup := range cleanups {
		cleanup()
	}
	o.chats.Wait()

	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	o.stopped = true
	clear(o.links)
	close(o.drained)
	return o.fault
}
