package peer

import (
	"bytes"
	"time"
)

func (l *pairLink) lock() {
	l.book.mu.Lock()
	l.reap()
	l.conn.mu.Lock()
}

func (l *pairLink) unlock() {
	l.conn.mu.Unlock()
	l.book.mu.Unlock()
}

func (l *pairLink) ask(intent pairIntent) (*pairStep, error) {
	if l == nil {
		return nil, ErrPairState
	}
	l.lock()
	defer l.unlock()
	if _, err := l.check(false); err != nil {
		return nil, err
	}
	return l.offer(intent, generation{}, true)
}

func (l *pairLink) refuse(
	result pairResult, gen generation, local bool,
) (*pairStep, error) {
	step := &pairStep{result: result}
	if local {
		return step, nil
	}
	w, err := l.respond(pairPayload{
		code: pairOutcome, generation: gen, result: result,
	})
	if err != nil {
		return nil, err
	}
	step.send = w
	return step, nil
}

// Called after checking current ownership. A local initiation is
// independent of either endpoint's eventual approval of the proposal.
func (l *pairLink) offer(
	intent pairIntent, gen generation, local bool,
) (*pairStep, error) {
	if p := l.slot.selected; p != nil && p.link == l {
		if p.intent != intent || gen != (generation{}) &&
			p.binding.generation != gen {
			return nil, ErrPairState
		}
		// No new action, signature, deadline or prompt.
		if !local {
			return nil, nil
		}
		return &pairStep{attempt: p}, nil
	}
	result, err := l.bound.pairRule(intent)
	if err != nil {
		return nil, err
	}
	if result != 0 {
		return l.refuse(result, gen, local)
	}
	if l.slot.selected != nil {
		if gen != (generation{}) {
			return nil, ErrPairState
		}
		return l.refuse(pairBusy, gen, local)
	}
	if l.spent {
		if !local && gen != (generation{}) {
			return l.refuse(pairDeclined, gen, false)
		}
		return nil, ErrPairStale
	}
	if l.position == pairHi && local {
		if p := l.request; p != nil {
			if p.intent != intent {
				return nil, ErrPairState
			}
			return &pairStep{attempt: p}, nil
		}
		p := &pairAttempt{link: l, intent: intent}
		l.request = p
		p.arm(time.Now().Add(l.book.budget))
		w, err := p.prepare(pairPayload{code: pairRequest, intent: intent})
		if err != nil {
			return nil, err
		}
		return &pairStep{attempt: p, send: w}, nil
	}
	if l.position == pairLo {
		gen, err = freshGeneration()
		if err != nil {
			return nil, err
		}
	}
	p, err := l.selectPair(intent, gen)
	if err != nil {
		return nil, err
	}
	step := &pairStep{attempt: p}
	if l.position == pairLo {
		step.send, err = p.prepare(pairPayload{
			code: pairProposal, intent: intent, generation: gen,
		})
		if err != nil {
			return nil, err
		}
	}
	return step, nil
}

// Only an unambiguously scoped malformed message can end pending work.
// In particular a damaged contender must not preempt a selection.
func (l *pairLink) malformed(raw []byte) {
	if len(raw) == 0 {
		return
	}
	code := pairCode(raw[0])
	if code == pairProposal && l.request != nil {
		l.request.end(ErrPairPayload)
	}
	if code < pairAuthorization || code > pairCancellation ||
		len(raw) < 1+generationSize {
		return
	}
	gen := generation(raw[1:])
	if gen == (generation{}) {
		if l.request != nil && (code == pairOutcome || code == pairCancellation) {
			l.request.end(ErrPairPayload)
		}
		return
	}
	if p := l.slot.selected; p != nil && p.link == l &&
		p.binding.generation == gen {
		p.end(ErrPairPayload)
	}
}

// The outer frame has already been authenticated and charged. Only the
// read queue is held on entry. An early reply may wait for the exact
// in-flight authorization, without blocking retirement or cancellation.
func (l *pairLink) receive(raw []byte) (*pairStep, error) {
	if l == nil {
		return nil, ErrPairState
	}
	m, parseErr := parsePairPayload(raw)
	for {
		l.lock()
		if _, err := l.check(false); err != nil {
			if p := l.slot.selected; p != nil && p.link == l && !p.mutual() {
				p.end(err)
			}
			l.unlock()
			return nil, err
		}
		if parseErr != nil {
			l.malformed(raw)
			l.unlock()
			return nil, parseErr
		}
		step, wait, err := l.dispatch(m, raw)
		l.unlock()
		if wait == nil {
			return step, err
		}
		select {
		case <-wait.done:
		case <-wait.attempt.done:
		case <-l.conn.done:
		}
	}
}

func (l *pairLink) dispatch(
	m pairPayload, raw []byte,
) (*pairStep, *pairWrite, error) {
	switch m.code {
	case pairRequest, pairProposal:
		if (m.code == pairRequest) != (l.position == pairLo) {
			return nil, nil, ErrPairState
		}
		step, err := l.offer(m.intent, m.generation, false)
		return step, nil, err
	case pairOutcome, pairCancellation:
		if m.generation == (generation{}) {
			if l.request == nil {
				return nil, nil, ErrPairStale
			}
			l.request.end(ErrPairRefused)
			return &pairStep{
				result: m.result, canceled: m.code == pairCancellation,
			}, nil, nil
		}
	case pairAuthorization, pairConfirmation:
		// Both require the exact selected generation below.
	}
	p := l.slot.selected
	if p == nil || p.link != l || p.binding.generation != m.generation {
		return nil, nil, ErrPairStale
	}
	if m.code == pairOutcome || m.code == pairCancellation {
		if m.result == pairBusy {
			return nil, nil, ErrPairStale
		}
		p.end(ErrPairRefused)
		return &pairStep{
			result: m.result, canceled: m.code == pairCancellation,
		}, nil, nil
	}
	remote := l.position.other()
	if m.signer != remote {
		p.end(ErrPairPayload)
		return nil, nil, ErrPairPayload
	}
	switch m.code {
	case pairAuthorization:
		if prior := p.proofs[remote-1].raw; prior != nil {
			if bytes.Equal(prior, raw) {
				return nil, nil, nil
			}
			p.end(ErrPairPayload)
			return nil, nil, ErrPairPayload
		}
		if err := p.acceptProof(remote, raw); err != nil {
			return nil, nil, err
		}
	case pairConfirmation:
		if w := p.pending; w != nil && w.writing &&
			pairCode(w.raw[0]) == pairAuthorization &&
			p.proofs[remote-1].raw != nil {
			return nil, w, nil
		}
		if err := p.candidate.check(&p.binding, remote, m); err != nil {
			p.end(err)
			return nil, nil, err
		}
		if p.remoteSeen {
			return nil, nil, nil
		}
		if _, err := p.validate(false); err != nil {
			return nil, nil, err
		}
		p.remoteSeen = true
	default:
		return nil, nil, ErrPairPayload
	}
	return &pairStep{attempt: p}, nil, nil
}
