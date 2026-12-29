//go:build kamune_v3_integration

package peer

// The driver receives protected chat data or a typed pairing step.
// Copies retain exactly the original attempt and single-use write.
// Never return a pairing payload, generation or exporter.
type V3TestBrokerEvent struct {
	routingSecret
	Pair V3TestPairAction
	Data []byte
}

type V3TestPairAction struct {
	routingSecret
	step *pairStep
}

type V3TestPairPrompt struct {
	routingSecret
	prompt *pairPrompt
}

// The four wire outcomes and a cancellation can only report failure.
// An action without a result is never evidence of local publication.
type V3TestPairResult byte

const (
	V3TestPairDeclined                  = V3TestPairResult(pairDeclined)
	V3TestPairBusy                      = V3TestPairResult(pairBusy)
	V3TestPairAlready                   = V3TestPairResult(pairAlready)
	V3TestPairStale                     = V3TestPairResult(pairStale)
	V3TestPairCanceled V3TestPairResult = 5
)

func (a V3TestPairAction) Result() V3TestPairResult {
	if a.step == nil {
		return 0
	}
	if a.step.canceled {
		return V3TestPairCanceled
	}
	return V3TestPairResult(a.step.result)
}

func (a V3TestPairAction) HasWrite() bool {
	return a.step != nil && a.step.send != nil
}

func (a V3TestPairAction) HasAttempt() bool {
	return a.step != nil && a.step.attempt != nil
}

func (a V3TestPairAction) SameAttempt(b V3TestPairAction) bool {
	return a.HasAttempt() && b.HasAttempt() && a.step.attempt == b.step.attempt
}

// All copies share one reader across ignored records and duplicates.
// An invalid inner operation consumes its authenticated record. Leave
// the next sequence available unless the record layer itself retired.
func (c V3TestBrokerChat) Next() (V3TestBrokerEvent, error) {
	var zero V3TestBrokerEvent
	if c.r.recordState == nil || c.reading == nil {
		return zero, ErrRetired
	}
	if !c.reading.CompareAndSwap(false, true) {
		return zero, ErrState
	}
	defer c.reading.Store(false)
	for {
		got, err := c.r.read(false)
		if err != nil {
			return zero, err
		}
		if got.pair != nil {
			return V3TestBrokerEvent{Pair: V3TestPairAction{step: got.pair}}, nil
		}
		if got.metadata.GetRoute() == chat {
			return V3TestBrokerEvent{Data: got.data}, nil
		}
	}
}

// Request only Establish. The selected coordinator, generation, budget
// and any other connection's reservation all stay with the pair book.
func (c V3TestBrokerChat) AskToPair() (V3TestPairAction, error) {
	if c.r.recordState == nil || c.r.pair == nil {
		return V3TestPairAction{}, ErrPairState
	}
	step, err := c.r.pair.ask(establishPair)
	return V3TestPairAction{step: step}, err
}

func (c V3TestBrokerChat) AskToReplacePair() (V3TestPairAction, error) {
	if c.r.recordState == nil || c.r.pair == nil ||
		c.r.pair.bound.result.outcome != recovery {
		return V3TestPairAction{}, ErrPairState
	}
	step, err := c.r.pair.ask(replacePair)
	return V3TestPairAction{step: step}, err
}

func (a V3TestPairAction) ReplacesPair() bool {
	return a.HasAttempt() && a.step.attempt.intent == replacePair
}

func (c V3TestBrokerChat) ownsAttempt(p *pairAttempt) bool {
	return c.r.recordState != nil && p != nil && p.link != nil &&
		c.r.pair == p.link
}

func (c V3TestBrokerChat) attempt(
	a V3TestPairAction,
) (*pairAttempt, error) {
	if !a.HasAttempt() || !c.ownsAttempt(a.step.attempt) {
		return nil, ErrPairState
	}
	return a.step.attempt, nil
}

// The reader can select a crossing proposal before a queued request
// is written. Only the matching live successor joins that initiation.
// The original write and all decisions on the old attempt stay stale.
func (c V3TestBrokerChat) JoinedPairRequest(a V3TestPairAction) bool {
	p, err := c.attempt(a)
	if err != nil {
		return false
	}
	l := p.link
	l.book.mu.Lock()
	defer l.book.mu.Unlock()
	l.reap()
	next := l.slot.selected
	return p.ended && p.err == nil && !p.proposed && next != nil &&
		next.link == l && next.intent == p.intent &&
		next.deadline.Equal(p.deadline)
}

func (c V3TestBrokerChat) PairPrompt(
	a V3TestPairAction,
) (V3TestPairPrompt, error) {
	p, err := c.attempt(a)
	if err != nil {
		return V3TestPairPrompt{}, err
	}
	q, err := p.offerApproval()
	return V3TestPairPrompt{prompt: q}, err
}

func pairAction(w *pairWrite, err error) (V3TestPairAction, error) {
	if err != nil || w == nil {
		return V3TestPairAction{}, err
	}
	return V3TestPairAction{step: &pairStep{send: w, attempt: w.attempt}}, nil
}

func (c V3TestBrokerChat) DecidePair(
	q V3TestPairPrompt, approve bool,
) (V3TestPairAction, error) {
	if q.prompt == nil || !c.ownsAttempt(q.prompt.attempt) {
		return V3TestPairAction{}, ErrPairState
	}
	return pairAction(q.prompt.decide(approve))
}

func (c V3TestBrokerChat) ConfirmPair(
	a V3TestPairAction,
) (V3TestPairAction, error) {
	p, err := c.attempt(a)
	if err != nil {
		return V3TestPairAction{}, err
	}
	return pairAction(p.confirm())
}

func (c V3TestBrokerChat) CancelPair(
	a V3TestPairAction,
) (V3TestPairAction, error) {
	p, err := c.attempt(a)
	if err != nil {
		return V3TestPairAction{}, err
	}
	return pairAction(p.cancel())
}

// Allow the bound terminal reply even when it has no attempt. send
// checks the write reservation again inside the serial record queue.
func (c V3TestBrokerChat) SendPair(a V3TestPairAction) error {
	if c.r.recordState == nil || !a.HasWrite() || c.r.pair == nil ||
		a.step.send.link != c.r.pair {
		return ErrPairState
	}
	return a.step.send.send()
}

func (c V3TestBrokerChat) CommitPair(a V3TestPairAction) error {
	p, err := c.attempt(a)
	if err != nil {
		return err
	}
	// A mutually confirmed attempt can survive transport interruption.
	// The current owner alone decides whether to associate the session.
	return p.commit()
}

// The application can drive the attempt without guessing readiness
// from a failed confirmation or exposing its authorizations.
type V3TestPairStage byte

const (
	V3PairWaiting V3TestPairStage = iota
	V3PairAsk
	V3PairConfirm
	V3PairCommit
	V3PairEnded
)

func (a V3TestPairAction) Stage() V3TestPairStage {
	if !a.HasAttempt() {
		return V3PairEnded
	}
	p := a.step.attempt
	l := p.link
	l.book.mu.Lock()
	defer l.book.mu.Unlock()
	l.reap()
	switch {
	case p.ended:
		return V3PairEnded
	case p.mutual():
		return V3PairCommit
	case p.pending != nil:
		return V3PairWaiting
	case p.proposed && p.prompt == nil && p.proofs[l.position-1].raw == nil:
		return V3PairAsk
	case !p.localSent && p.candidate.root != nil:
		return V3PairConfirm
	default:
		return V3PairWaiting
	}
}

// A superseded request ends without error. Only CommitPair can
// report successful publication of a selected proposal.
func (a V3TestPairAction) Done() <-chan struct{} {
	if !a.HasAttempt() {
		return nil
	}
	return a.step.attempt.done
}

func (a V3TestPairAction) Failed() bool {
	select {
	case <-a.Done():
		return a.step.attempt.err != nil
	default:
		return false
	}
}

func (e V3TestBrokerEvent) IsPair() bool { return e.Pair.step != nil }
