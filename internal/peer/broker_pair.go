//go:build !kamune_v3_profile || kamune_v3_integration

package peer

// The driver receives protected chat data or a typed pairing step.
// Copies retain exactly the original attempt and single-use write.
// Never return a pairing payload, generation or exporter.
type V3BrokerEvent struct {
	routingSecret
	Pair V3PairAction
	Data []byte
}

type V3PairAction struct {
	routingSecret
	step *pairStep
}

type V3PairPrompt struct {
	routingSecret
	prompt *pairPrompt
}

// The four wire outcomes and a cancellation can only report failure.
// An action without a result is never evidence of local publication.
type V3PairResult byte

const (
	V3PairDeclined              = V3PairResult(pairDeclined)
	V3PairBusy                  = V3PairResult(pairBusy)
	V3PairAlready               = V3PairResult(pairAlready)
	V3PairStale                 = V3PairResult(pairStale)
	V3PairCanceled V3PairResult = 5
)

func (a V3PairAction) Result() V3PairResult {
	if a.step == nil {
		return 0
	}
	if a.step.canceled {
		return V3PairCanceled
	}
	return V3PairResult(a.step.result)
}

func (a V3PairAction) HasWrite() bool {
	return a.step != nil && a.step.send != nil
}

func (a V3PairAction) HasAttempt() bool {
	return a.step != nil && a.step.attempt != nil
}

func (a V3PairAction) SameAttempt(b V3PairAction) bool {
	return a.HasAttempt() && b.HasAttempt() && a.step.attempt == b.step.attempt
}

// All copies share one reader across ignored records and duplicates.
// An invalid inner operation consumes its authenticated record. Leave
// the next sequence available unless the record layer itself retired.
func (c V3BrokerChat) Next() (V3BrokerEvent, error) {
	var zero V3BrokerEvent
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
			return V3BrokerEvent{Pair: V3PairAction{step: got.pair}}, nil
		}
		if got.metadata.GetRoute() == chat {
			return V3BrokerEvent{Data: got.data}, nil
		}
	}
}

// Request only Establish. The selected coordinator, generation, budget
// and any other connection's reservation all stay with the pair book.
func (c V3BrokerChat) AskToPair() (V3PairAction, error) {
	if c.r.recordState == nil || c.r.pair == nil {
		return V3PairAction{}, ErrPairState
	}
	step, err := c.r.pair.ask(establishPair)
	return V3PairAction{step: step}, err
}

func (c V3BrokerChat) AskToReplacePair() (V3PairAction, error) {
	if c.r.recordState == nil || c.r.pair == nil ||
		c.r.pair.bound.result.outcome != recovery {
		return V3PairAction{}, ErrPairState
	}
	step, err := c.r.pair.ask(replacePair)
	return V3PairAction{step: step}, err
}

func (a V3PairAction) ReplacesPair() bool {
	return a.HasAttempt() && a.step.attempt.intent == replacePair
}

func (c V3BrokerChat) ownsAttempt(p *pairAttempt) bool {
	return c.r.recordState != nil && p != nil && p.link != nil &&
		c.r.pair == p.link
}

func (c V3BrokerChat) attempt(
	a V3PairAction,
) (*pairAttempt, error) {
	if !a.HasAttempt() || !c.ownsAttempt(a.step.attempt) {
		return nil, ErrPairState
	}
	return a.step.attempt, nil
}

// The reader can select a crossing proposal before a queued request
// is written. Only the matching live successor joins that initiation.
// The original write and all decisions on the old attempt stay stale.
func (c V3BrokerChat) JoinedPairRequest(a V3PairAction) bool {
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

func (c V3BrokerChat) PairPrompt(
	a V3PairAction,
) (V3PairPrompt, error) {
	p, err := c.attempt(a)
	if err != nil {
		return V3PairPrompt{}, err
	}
	q, err := p.offerApproval()
	return V3PairPrompt{prompt: q}, err
}

func pairAction(w *pairWrite, err error) (V3PairAction, error) {
	if err != nil || w == nil {
		return V3PairAction{}, err
	}
	return V3PairAction{step: &pairStep{send: w, attempt: w.attempt}}, nil
}

func (c V3BrokerChat) DecidePair(
	q V3PairPrompt, approve bool,
) (V3PairAction, error) {
	if q.prompt == nil || !c.ownsAttempt(q.prompt.attempt) {
		return V3PairAction{}, ErrPairState
	}
	return pairAction(q.prompt.decide(approve))
}

func (c V3BrokerChat) ConfirmPair(
	a V3PairAction,
) (V3PairAction, error) {
	p, err := c.attempt(a)
	if err != nil {
		return V3PairAction{}, err
	}
	return pairAction(p.confirm())
}

func (c V3BrokerChat) CancelPair(
	a V3PairAction,
) (V3PairAction, error) {
	p, err := c.attempt(a)
	if err != nil {
		return V3PairAction{}, err
	}
	return pairAction(p.cancel())
}

// Allow the bound terminal reply even when it has no attempt. send
// checks the write reservation again inside the serial record queue.
func (c V3BrokerChat) SendPair(a V3PairAction) error {
	if c.r.recordState == nil || !a.HasWrite() || c.r.pair == nil ||
		a.step.send.link != c.r.pair {
		return ErrPairState
	}
	return a.step.send.send()
}

func (c V3BrokerChat) CommitPair(a V3PairAction) error {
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
type V3PairStage byte

const (
	V3PairWaiting V3PairStage = iota
	V3PairAsk
	V3PairConfirm
	V3PairCommit
	V3PairEnded
)

func (a V3PairAction) Stage() V3PairStage {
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
func (a V3PairAction) Done() <-chan struct{} {
	if !a.HasAttempt() {
		return nil
	}
	return a.step.attempt.done
}

func (a V3PairAction) Failed() bool {
	select {
	case <-a.Done():
		return a.step.attempt.err != nil
	default:
		return false
	}
}

func (e V3BrokerEvent) IsPair() bool { return e.Pair.step != nil }
