package peer

import (
	"context"
	"crypto/sha512"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/kamune-org/kamune/internal/box/pb"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

var (
	ErrRetired   = errors.New("peer connection retired")
	ErrPeerClose = errors.New("authenticated peer close")
)

// One intent identifies one authenticated exchange. This is private
// in-memory state, never a serialized session or a recovery credential.
type attachment struct {
	id     sessionID
	pin    peerpin.Revision
	req    request
	result decision
	final  [sha512.Size]byte
	side   role
}

type ending byte

const (
	interrupted ending = iota
	localClose
	peerClose
)

// A checkpoint must still belong to this exact open connection. Stop
// scheduling it on done, even when cleanup has yet to acquire the owner.
type recordLifetime struct {
	record     *recordState
	done       <-chan struct{}
	invalidate func() func()
}

// Hold the matching reservation. Recheck the pin, ownership,
// pair generation, eligibility
// and cancellation atomically with commit. On revocation, invalidate
// under owner serialization and run the returned cleanup after unlocking.
// A failed commit must neither retain nor call invalidate.
type recordOwner interface {
	retirement
	abandon() error
	attach(context.Context, attachment, recordLifetime, rootBorrow) error
}

type retirement interface {
	detach(attachment, ending, time.Time)
}

// Copies share both serial queues, the retirement gate and all counters.
type records struct{ *recordState }

type recordState struct {
	wire            carrier
	owner           retirement
	done            chan struct{}
	settled         chan struct{} // owner has finished recording the end
	released        func()
	saveChat        func(bool, time.Time, []byte) error
	pongs           chan [8]byte
	probe           *challenge
	pair            *pairLink
	out, in         *direction
	exporter        []byte
	local           peercred.Key
	discovery       discovery
	attached        attachment
	writeMu, readMu sync.Mutex
	mu              sync.Mutex
	transportLost   bool // published once on close(done)
}

// activate is the last action of the serial handshake driver. The shared
// claim also prevents duplicate installation through a copy of verified.
func (v *verified) activate(w carrier, o recordOwner) (_ records, err error) {
	if v.claimed == nil || !v.claimed.CompareAndSwap(false, true) {
		return records{}, ErrState
	}
	defer v.h.discard()
	if w == nil {
		return records{}, ErrState
	}
	committed := false
	defer func() {
		if !committed {
			if o != nil {
				err = errors.Join(err, o.abandon())
			}
			err = errors.Join(err, w.Close())
		}
	}()
	if o == nil || v.pin.Identity == (attest.PublicIdentity{}) {
		return records{}, ErrState
	}
	if err := checkRevision(v.ctx, v.pins, v.pin, v.key); err != nil {
		return records{}, err
	}
	intent := attachment{
		pin: v.pin, side: v.h.side, req: v.h.req, result: v.h.result,
	}
	keys, err := v.h.derive()
	if err != nil {
		return records{}, err
	}
	defer keys.discard()
	intent.id, intent.final = keys.id, keys.final
	out, err := newDirection(keys.id, c2s, keys.c2s)
	if err != nil {
		return records{}, err
	}
	in, err := newDirection(keys.id, s2c, keys.s2c)
	if err != nil {
		return records{}, err
	}
	if intent.side == listener {
		out, in = in, out
	}
	r := records{&recordState{
		wire: w, owner: o, attached: intent, local: v.key,
		out: out, in: in, exporter: keys.exporter,
		done: make(chan struct{}), pongs: make(chan [8]byte, 1),
	}}
	keys.exporter = nil
	r.pair, err = v.pair.link(r)
	if err != nil {
		clear(r.exporter)
		return records{}, err
	}
	// A successful New recheck, ordinary matching New, continuation
	// or fallback needs a fresh pool. A restricted Recovery never
	// inherits the initiator's or listener's previous generation.
	var gen generation
	if intent.req.generation == intent.result.generation {
		gen = intent.req.generation
	}
	err = r.withRoot(gen, func(borrow rootBorrow) error {
		life := recordLifetime{record: r.recordState,
			done: r.done, invalidate: r.invalidate}
		return o.attach(v.ctx, intent, life, borrow)
	})
	if err != nil {
		clear(r.exporter)
		return records{}, err
	}
	committed = true
	// The owner now has an attachment. Cancellation here is a detach,
	// never a rollback of a successful commit.
	if err := v.ctx.Err(); err != nil {
		r.interrupt()
		return records{}, err
	}
	select {
	case <-r.done:
		return records{}, ErrRetired
	default:
	}
	go r.answerPings()
	return r, nil
}

// Mark retirement before releasing any serial queue. Close can block
// or reenter the owner, so run cleanup outside every lock.
func (r records) retireLocked(why ending) func() {
	if r.out == nil {
		return func() {}
	}
	end := time.Now()
	close(r.done)
	r.out.aead, r.in.aead = nil, nil
	r.out, r.in = nil, nil
	clear(r.exporter)
	r.exporter = nil
	r.local = peercred.Key{}
	r.probe = nil
	r.discovery = discovery{}
	o, intent := r.owner, r.attached
	released := r.released
	r.released = nil
	r.owner, r.attached = nil, attachment{}
	r.saveChat = nil
	return func() {
		if released != nil {
			defer released()
		}
		r.pair.retired()
		o.detach(intent, why, end)
		if r.settled != nil {
			close(r.settled)
		}
		_ = r.wire.Close()
	}
}

func (r records) invalidate() func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.retireLocked(interrupted)
}

func (r records) interrupt() {
	cleanup := r.invalidate()
	cleanup()
}

type outbound struct {
	probe   *challenge
	catalog *catalog
	data    []byte
	route   pb.Route
}

func (r records) send(route pb.Route, data []byte) error {
	return r.write(outbound{route: route, data: data})
}

// Share identical record charging and retirement across every route.
// The caller holds the write queue and mu. Run cleanup outside both.
func (r records) sealLocked(
	route pb.Route, data []byte,
) ([]byte, func(), error) {
	return r.sealAt(route, data, time.Now())
}

func (r records) sealAt(
	route pb.Route, data []byte, at time.Time,
) ([]byte, func(), error) {
	plain, err := r.out.prepare(r.local, route, data, at)
	if err != nil {
		if errors.Is(err, ErrRecordLimit) || errors.Is(err, peercred.ErrClosed) {
			return nil, r.retireLocked(interrupted), err
		}
		return nil, nil, err
	}
	defer clear(plain)
	wire, err := r.out.seal(plain)
	if err != nil {
		return nil, r.retireLocked(interrupted), err
	}
	return wire, nil, nil
}

func (r records) write(msg outbound) error {
	if msg.route == closeChat && len(msg.data) == 0 {
		r.mu.Lock()
		owner, ok := r.owner.(*localOwner)
		r.mu.Unlock()
		if ok {
			return owner.disconnect(r)
		}
	}
	var cleanup func()
	r.writeMu.Lock()
	defer func() {
		r.writeMu.Unlock()
		if cleanup != nil {
			cleanup()
		}
	}()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.out == nil {
		return ErrRetired
	}
	route, data, p := msg.route, msg.data, msg.probe
	var offer *announcing
	switch route {
	case capabilities:
		var err error
		offer, err = r.discovery.prepare(data, msg.catalog)
		if err != nil {
			return err
		}
	case sessionData:
		e, err := parseExtension(data)
		if err != nil {
			return err
		}
		d := &r.discovery
		if err := validateOperation(e, d.selected, d.types); err != nil {
			return err
		}
	case pairing:
		// Only a bound, single-use pairing write may use this route.
		return ErrPairState
	case chat, ping, pong, closeChat:
		// Core routes never depend on an advertisement.
	default:
		return ErrRoute
	}
	if p != nil {
		if r.probe != nil {
			return ErrProbePending
		}
		if err := p.expired(); err != nil {
			return err
		}
	}
	sent := time.Now()
	wire, cleanup, err := r.sealAt(route, data, sent)
	if err != nil {
		return err
	}
	if p != nil {
		r.probe = p
	}
	if offer != nil {
		r.discovery.pending = offer
	}
	r.mu.Unlock()
	n, err := r.wire.writeFrame(wire)
	r.mu.Lock()
	if err == nil && n != len(wire) {
		err = io.ErrShortWrite
	}
	if err != nil {
		cleanup = r.wireFailureLocked(err)
		return err
	}
	if r.out == nil {
		return ErrRetired
	}
	if route == chat && r.saveChat != nil {
		if err := r.saveChat(true, sent, data); err != nil {
			cleanup = r.retireLocked(interrupted)
			return errors.Join(ErrRetired, err)
		}
	}
	if offer != nil {
		r.discovery.sent()
	}
	if route == closeChat {
		cleanup = r.retireLocked(localClose)
	}
	return nil
}

// Read and authenticate one record. Controls never reach the application.
// The client driver must recheck liveness when delivering any queued work.
func (r records) read(evidence bool) (record, error) {
	var cleanup func()
	r.readMu.Lock()
	defer func() {
		r.readMu.Unlock()
		if cleanup != nil {
			cleanup()
		}
	}()
	select {
	case <-r.done:
		return record{}, ErrRetired
	default:
	}
	raw, err := r.wire.readFrame(recordLength)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.in == nil {
		return record{}, ErrRetired
	}
	if err != nil {
		if !errors.Is(err, ErrIdle) || !transportError(err) {
			cleanup = r.wireFailureLocked(err)
		}
		return record{}, err
	}
	rec, err := r.in.open(r.attached.pin.Identity, raw, evidence)
	if err != nil {
		cleanup = r.retireLocked(interrupted)
		return record{}, err
	}
	switch rec.metadata.Route {
	case chat:
		if r.saveChat != nil {
			sent := rec.metadata.Timestamp.AsTime()
			if err := r.saveChat(false, sent, rec.data); err != nil {
				cleanup = r.retireLocked(interrupted)
				return record{}, errors.Join(ErrRetired, err)
			}
		}
		return rec, nil
	case pairing:
		r.mu.Unlock()
		step, err := r.pair.receive(rec.data)
		r.mu.Lock()
		if r.in == nil {
			return record{}, ErrRetired
		}
		if err != nil || step == nil {
			return record{}, err
		}
		return record{pair: step}, nil
	case capabilities:
		return record{}, r.discovery.receive(rec.data)
	case sessionData:
		op, err := r.receiveExtension(rec.data)
		if err != nil {
			return record{}, err
		}
		rec.data, rec.extension = nil, op
		return rec, nil
	case closeChat:
		cleanup = r.retireLocked(peerClose)
		return record{}, ErrPeerClose
	case pong:
		r.acceptPong([8]byte(rec.data))
	case ping:
		r.mu.Unlock()
		select {
		case r.pongs <- [8]byte(rec.data):
		case <-r.done:
		}
		r.mu.Lock()
		if r.in == nil {
			return record{}, ErrRetired
		}
	default:
		return rec, nil
	}
	return record{}, nil
}
