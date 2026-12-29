//go:build !kamune_v3_profile || kamune_v3_integration

package peer

// The driver receives protected chat data or a typed pairing step.
// Copies retain exactly the original attempt and single-use write.
// Never return a pairing payload, generation or exporter.
type BrokerEvent struct {
	routingSecret
	Signed *SignedMessage
	Pair   PairAction
	Data   []byte
}

type PairAction struct {
	routingSecret
	step *pairStep
}

type PairPrompt struct {
	routingSecret
	prompt *pairPrompt
}

// The four wire outcomes and a cancellation can only report failure.
// An action without a result is never evidence of local publication.
type PairResult byte

const (
	PairDeclined            = PairResult(pairDeclined)
	PairBusy                = PairResult(pairBusy)
	PairAlready             = PairResult(pairAlready)
	PairStale               = PairResult(pairStale)
	PairCanceled PairResult = 5
)

func (a PairAction) Result() PairResult {
	if a.step == nil {
		return 0
	}
	if a.step.canceled {
		return PairCanceled
	}
	return PairResult(a.step.result)
}

func (a PairAction) HasWrite() bool {
	return a.step != nil && a.step.send != nil
}

func (a PairAction) HasAttempt() bool {
	return a.step != nil && a.step.attempt != nil
}

func (a PairAction) SameAttempt(b PairAction) bool {
	return a.HasAttempt() && b.HasAttempt() && a.step.attempt == b.step.attempt
}

func (c BrokerChat) Next() (BrokerEvent, error) {
	return c.ReadEvent(false)
}

// ReadEvent optionally preserves accepted chat signatures.
// All copies share one reader across ignored records and duplicates.
// An invalid inner operation consumes its authenticated record. Leave
// the next sequence available unless the record layer itself retired.
func (c BrokerChat) ReadEvent(signed bool) (BrokerEvent, error) {
	var zero BrokerEvent
	if c.r.recordState == nil || c.reading == nil {
		return zero, ErrRetired
	}
	if !c.reading.CompareAndSwap(false, true) {
		return zero, ErrState
	}
	defer c.reading.Store(false)
	for {
		got, err := c.r.read(signed)
		if err != nil {
			return zero, err
		}
		if got.pair != nil {
			return BrokerEvent{Pair: PairAction{step: got.pair}}, nil
		}
		if got.metadata.GetRoute() == chat {
			return BrokerEvent{Data: got.data, Signed: got.signed}, nil
		}
	}
}

// Request only Establish. The selected coordinator, generation, budget
// and any other connection's reservation all stay with the pair book.
func (c BrokerChat) AskToPair() (PairAction, error) {
	if c.r.recordState == nil || c.r.pair == nil {
		return PairAction{}, ErrPairState
	}
	step, err := c.r.pair.ask(establishPair)
	return PairAction{step: step}, err
}

func (c BrokerChat) AskToReplacePair() (PairAction, error) {
	if c.r.recordState == nil || c.r.pair == nil ||
		c.r.pair.bound.result.outcome != recovery {
		return PairAction{}, ErrPairState
	}
	step, err := c.r.pair.ask(replacePair)
	return PairAction{step: step}, err
}

func (a PairAction) ReplacesPair() bool {
	return a.HasAttempt() && a.step.attempt.intent == replacePair
}

func (c BrokerChat) ownsAttempt(p *pairAttempt) bool {
	return c.r.recordState != nil && p != nil && p.link != nil &&
		c.r.pair == p.link
}

func (c BrokerChat) attempt(
	a PairAction,
) (*pairAttempt, error) {
	if !a.HasAttempt() || !c.ownsAttempt(a.step.attempt) {
		return nil, ErrPairState
	}
	return a.step.attempt, nil
}

// The reader can select a crossing proposal before a queued request
// is written. Only the matching live successor joins that initiation.
// The original write and all decisions on the old attempt stay stale.
func (c BrokerChat) JoinedPairRequest(a PairAction) bool {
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

func (c BrokerChat) PairPrompt(
	a PairAction,
) (PairPrompt, error) {
	p, err := c.attempt(a)
	if err != nil {
		return PairPrompt{}, err
	}
	q, err := p.offerApproval()
	return PairPrompt{prompt: q}, err
}

func pairAction(w *pairWrite, err error) (PairAction, error) {
	if err != nil || w == nil {
		return PairAction{}, err
	}
	return PairAction{step: &pairStep{send: w, attempt: w.attempt}}, nil
}

func (c BrokerChat) DecidePair(
	q PairPrompt, approve bool,
) (PairAction, error) {
	if q.prompt == nil || !c.ownsAttempt(q.prompt.attempt) {
		return PairAction{}, ErrPairState
	}
	return pairAction(q.prompt.decide(approve))
}

func (c BrokerChat) ConfirmPair(
	a PairAction,
) (PairAction, error) {
	p, err := c.attempt(a)
	if err != nil {
		return PairAction{}, err
	}
	return pairAction(p.confirm())
}

func (c BrokerChat) CancelPair(
	a PairAction,
) (PairAction, error) {
	p, err := c.attempt(a)
	if err != nil {
		return PairAction{}, err
	}
	return pairAction(p.cancel())
}

// Allow the bound terminal reply even when it has no attempt. send
// checks the write reservation again inside the serial record queue.
func (c BrokerChat) SendPair(a PairAction) error {
	if c.r.recordState == nil || !a.HasWrite() || c.r.pair == nil ||
		a.step.send.link != c.r.pair {
		return ErrPairState
	}
	return a.step.send.send()
}

func (c BrokerChat) CommitPair(a PairAction) error {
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
type PairStage byte

const (
	PairWaiting PairStage = iota
	PairAsk
	PairConfirm
	PairCommit
	PairEnded
)

func (a PairAction) Stage() PairStage {
	if !a.HasAttempt() {
		return PairEnded
	}
	p := a.step.attempt
	l := p.link
	l.book.mu.Lock()
	defer l.book.mu.Unlock()
	l.reap()
	switch {
	case p.ended:
		return PairEnded
	case p.mutual():
		return PairCommit
	case p.pending != nil:
		return PairWaiting
	case p.proposed && p.prompt == nil && p.proofs[l.position-1].raw == nil:
		return PairAsk
	case !p.localSent && p.candidate.root != nil:
		return PairConfirm
	default:
		return PairWaiting
	}
}

// A superseded request ends without error. Only CommitPair can
// report successful publication of a selected proposal.
func (a PairAction) Done() <-chan struct{} {
	if !a.HasAttempt() {
		return nil
	}
	return a.step.attempt.done
}

func (a PairAction) Failed() bool {
	select {
	case <-a.Done():
		return a.step.attempt.err != nil
	default:
		return false
	}
}

func (e BrokerEvent) IsPair() bool { return e.Pair.step != nil }
