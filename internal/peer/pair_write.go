package peer

import "time"

// At most one pending attempt write and one immediate reply per link.
// Reservation identity, not just message bytes, authorizes a write.
type pairWrite struct {
	link     *pairLink
	attempt  *pairAttempt
	done     chan struct{}
	deadline time.Time
	raw      []byte
	revision uint64
	writing  bool
}

func (p *pairAttempt) queue(raw []byte) *pairWrite {
	p.pending = &pairWrite{
		link: p.link, attempt: p, raw: raw,
		done: make(chan struct{}), deadline: p.deadline,
	}
	return p.pending
}

func (p *pairAttempt) prepare(m pairPayload) (*pairWrite, error) {
	raw, err := m.encode()
	if err != nil {
		p.end(err)
		return nil, err
	}
	return p.queue(raw), nil
}

func (l *pairLink) respond(m pairPayload) (*pairWrite, error) {
	if m.code != pairOutcome && m.code != pairCancellation {
		return nil, ErrPairState
	}
	if w := l.reply; w != nil && w.revision == l.slot.changed &&
		time.Now().Before(w.deadline) {
		// A generation-specific decline supersedes a crossing withdrawal.
		if pairCode(w.raw[0]) != pairCancellation ||
			generation(w.raw[1:]) != (generation{}) ||
			m.result != pairDeclined || m.generation == (generation{}) {
			return nil, ErrPairState
		}
	}
	raw, err := m.encode()
	if err != nil {
		return nil, err
	}
	l.reply = &pairWrite{
		link: l, raw: raw, deadline: time.Now().Add(l.book.budget),
		revision: l.slot.changed, done: make(chan struct{}),
	}
	return l.reply, nil
}

func (w *pairWrite) check() error {
	l, p := w.link, w.attempt
	if p != nil {
		if p.pending != w {
			return ErrPairStale
		}
		_, err := p.validate(false)
		return err
	}
	// A terminal reply may describe the attempt just aborted. It
	// cannot grant new rights or cross any further invalidation.
	if l.reply != w || l.slot.changed != w.revision ||
		!time.Now().Before(w.deadline) {
		return ErrPairStale
	}
	_, err := l.checkAttachment(false)
	return err
}

func (w *pairWrite) begin() ([]byte, func(), error) {
	w.link.lock()
	defer w.link.unlock()
	if w.writing {
		return nil, nil, ErrPairStale
	}
	if err := w.check(); err != nil {
		return nil, nil, err
	}
	w.writing = true
	wire, cleanup, err := w.link.conn.sealLocked(pairing, w.raw)
	if err != nil {
		if w.attempt != nil {
			w.attempt.end(err)
		} else {
			w.link.reply = nil
		}
		close(w.done)
	}
	return wire, cleanup, err
}

func (w *pairWrite) complete() error {
	w.link.lock()
	defer w.link.unlock()
	defer close(w.done)
	p := w.attempt
	if p != nil && p.ended && p.err == nil &&
		pairCode(w.raw[0]) == pairRequest {
		// A proposal can supersede the request before this callback.
		return nil
	}
	if err := w.check(); err != nil {
		return err
	}
	if p == nil {
		w.link.reply = nil
		return nil
	}
	p.pending = nil
	switch pairCode(w.raw[0]) {
	case pairRequest:
		// Keep the request slot until its response or deadline.
	case pairProposal:
		p.proposed = true
	case pairAuthorization:
		return p.acceptProof(w.link.position, w.raw)
	case pairConfirmation:
		p.localSent = true
	default:
		p.end(ErrPairState)
		return ErrPairState
	}
	return nil
}

// The serial queue spans I/O. Never hold the owner or record mutex
// across the carrier write. Once sealed, any uncertainty retires both
// traffic directions before releasing this queue.
func (w *pairWrite) send() error {
	r := w.link.conn
	r.writeMu.Lock()
	wire, cleanup, err := w.begin()
	if err == nil {
		if err = writeFrame(r.wire, wire); err != nil {
			r.mu.Lock()
			cleanup = r.wireFailureLocked(err)
			r.mu.Unlock()
			close(w.done)
		} else {
			err = w.complete()
		}
	}
	r.writeMu.Unlock()
	if cleanup != nil {
		cleanup()
	}
	return err
}
