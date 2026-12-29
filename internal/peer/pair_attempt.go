package peer

import (
	"context"
	"errors"
	"time"
)

var ErrPairRefused = errors.New("pairing refused")

// The driver handles only typed core actions, never an untrusted payload.
// None of the four outcome codes can establish success.
type pairStep struct {
	attempt  *pairAttempt
	send     *pairWrite
	result   pairResult
	canceled bool
}

// Protected by link.book.mu. The timer outlives the transport if both
// confirmations succeeded. Calls reference this exact reservation.
type pairAttempt struct {
	link       *pairLink
	timer      *time.Timer
	done       chan struct{}
	pending    *pairWrite
	prompt     *pairPrompt
	err        error
	deadline   time.Time
	proofs     [2]verifiedAuthorization
	candidate  pairCandidate
	binding    pairBinding
	intent     pairIntent
	proposed   bool
	localSent  bool
	remoteSeen bool
	ended      bool
}

func (p *pairAttempt) mutual() bool {
	return p.localSent && p.remoteSeen
}

func (p *pairAttempt) arm(end time.Time) {
	p.deadline = end
	p.done = make(chan struct{})
	p.timer = time.AfterFunc(time.Until(end), func() {
		p.link.book.mu.Lock()
		defer p.link.book.mu.Unlock()
		p.end(context.DeadlineExceeded)
	})
}

// End only the same request or selection. A pre-proposal request never
// held a pair reservation and cannot invalidate another conversation.
func (p *pairAttempt) end(err error) {
	if p.ended {
		return
	}
	l := p.link
	if l.request == p {
		l.request = nil
		l.spent = true
	}
	if l.slot.selected == p {
		l.slot.selected = nil
		l.book.advance(l.slot)
		// After detach a mutual attempt alone kept the link alive.
		if o, ok := l.book.owner.(*localOwner); ok {
			link := o.links[l.bound.id]
			if link != nil && link.record == nil && link.intent == l.bound {
				delete(o.links, l.bound.id)
			}
		}
	}
	p.timer.Stop()
	p.candidate.discard()
	p.proofs = [2]verifiedAuthorization{}
	p.binding.p = nil
	if err != nil {
		p.binding = pairBinding{}
	}
	p.pending = nil
	p.prompt = nil
	p.ended, p.err = true, err
	close(p.done)
}

func (l *pairLink) reap() {
	l.slot.reap()
	if p := l.request; p != nil {
		switch {
		case !l.current():
			p.end(ErrPairStale)
		case !time.Now().Before(p.deadline):
			p.end(context.DeadlineExceeded)
		}
	}
}

// Both locks held. Recheck after potentially lengthy signing or proof
// verification and before accepting a write completion.
func (p *pairAttempt) validate(pairOnly bool) (pairStatus, error) {
	l := p.link
	if p.ended || l.request != p && l.slot.selected != p {
		if p.err != nil {
			return pairStatus{}, p.err
		}
		return pairStatus{}, ErrPairStale
	}
	status, err := l.check(pairOnly)
	if err == nil && !time.Now().Before(p.deadline) {
		err = context.DeadlineExceeded
	}
	if err != nil {
		p.end(err)
	}
	return status, err
}

// Check available state under the reservation lock before proposing
// or prompting. The pending generation lives only in this attempt.
func (l *pairLink) selectPair(
	intent pairIntent, g generation,
) (*pairAttempt, error) {
	a := l.bound
	if l.slot.selected != nil || l.spent || g == (generation{}) ||
		g == a.req.generation || g == a.result.generation {
		return nil, ErrPairStale
	}
	end := time.Now().Add(l.book.budget)
	if q := l.request; q != nil {
		if q.intent != intent {
			return nil, ErrPairState
		}
		end = q.deadline
	}
	b, pos, err := bindPair(
		l.book.key.Identity(), a.pin.Identity, intent, g, a.final,
	)
	if err != nil {
		return nil, err
	}
	if pos != l.position {
		return nil, ErrPairState
	}
	if err := l.book.owner.checkGeneration(a.pin, g); err != nil {
		return nil, err
	}
	if l.request != nil {
		l.request.end(nil)
	}
	p := &pairAttempt{
		link: l, intent: intent, binding: b, proposed: pos == pairHi,
	}
	l.slot.selected = p
	p.arm(end)
	if _, err := p.validate(false); err != nil {
		return nil, err
	}
	return p, nil
}

// A request cannot supply a prompt. Only a selected proposal, fully
// written by the coordinator, can issue this single-use approval.
type pairPrompt struct {
	attempt *pairAttempt
}

func (p *pairAttempt) offerApproval() (*pairPrompt, error) {
	l := p.link
	l.lock()
	defer l.unlock()
	if _, err := p.validate(false); err != nil {
		return nil, err
	}
	if !p.proposed || p.pending != nil || p.prompt != nil ||
		p.proofs[l.position-1].raw != nil {
		return nil, ErrPairState
	}
	p.prompt = &pairPrompt{attempt: p}
	return p.prompt, nil
}

func (q *pairPrompt) decide(approve bool) (*pairWrite, error) {
	p := q.attempt
	l := p.link
	l.lock()
	defer l.unlock()
	if _, err := p.validate(false); err != nil {
		return nil, err
	}
	if p.prompt != q {
		return nil, ErrPairState
	}
	p.prompt = nil
	if !approve {
		g := p.binding.generation
		p.end(ErrPairRefused)
		return l.respond(pairPayload{
			code: pairOutcome, generation: g,
			result: pairDeclined,
		})
	}
	raw, err := p.binding.authorize(l.conn.local, l.position)
	if err != nil {
		p.end(err)
		return nil, err
	}
	if _, err := p.validate(false); err != nil {
		return nil, err
	}
	return p.queue(raw), nil
}

// Never reconstruct the local authorization. The write completion and
// inbound proof path supply their respective exact authenticated bytes.
func (p *pairAttempt) acceptProof(
	pos pairPosition, raw []byte,
) error {
	proof, err := p.binding.verify(pos, raw)
	if err != nil {
		p.end(err)
		return err
	}
	if _, err := p.validate(false); err != nil {
		return err
	}
	p.proofs[pos-1] = proof
	if p.proofs[pos.other()-1].raw == nil {
		return nil
	}
	p.candidate, err = p.binding.derive(p.link.conn.exporter, p.proofs)
	if err != nil {
		p.end(err)
	}
	return err
}

func (p *pairAttempt) confirm() (*pairWrite, error) {
	l := p.link
	l.lock()
	defer l.unlock()
	if _, err := p.validate(false); err != nil {
		return nil, err
	}
	if p.pending != nil || p.localSent || p.candidate.root == nil {
		return nil, ErrPairState
	}
	m, err := p.candidate.confirmation(&p.binding, l.position)
	if err != nil {
		p.end(err)
		return nil, err
	}
	return p.prepare(m)
}

func (p *pairAttempt) cancel() (*pairWrite, error) {
	l := p.link
	l.lock()
	defer l.unlock()
	if _, err := p.validate(p.mutual()); err != nil {
		return nil, err
	}
	g := p.binding.generation
	p.end(context.Canceled)
	if l.conn.out == nil {
		return nil, nil
	}
	return l.respond(pairPayload{code: pairCancellation, generation: g})
}

// A synchronous owner transaction decides the race with cancellation.
// It must never retain the borrowed root on error. A transport drop by
// itself cannot discard a candidate after mutual confirmation.
func (p *pairAttempt) commit() error {
	l := p.link
	l.lock()
	defer l.unlock()
	if !p.mutual() {
		return ErrPairState
	}
	status, err := p.validate(true)
	if err != nil {
		return err
	}
	intent := pairPublication{
		attachment: l.bound, root: p.candidate.root,
		generation: p.binding.generation,
		associate:  status.live && status.eligible,
	}
	var gen generation
	if intent.associate {
		gen = intent.generation
	}
	err = l.conn.lendRoot(gen, true, func(borrow rootBorrow) error {
		return l.book.owner.publish(intent, borrow)
	})
	p.end(err)
	return err
}
