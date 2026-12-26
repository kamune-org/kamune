package peer

// RFC010 §7.1 after the current revision and attachment checks. A zero
// result only permits asking. It has no encoding as a successful outcome
// and grants neither permanent consent nor authority to replace a pair.
func (a *attachment) pairRule(intent pairIntent) (pairResult, error) {
	if !intent.valid() {
		return 0, ErrPairPayload
	}
	if !a.req.permitsSuccess(a.result) {
		return 0, ErrPairState
	}
	if a.req.generation == a.result.generation {
		if a.req.generation != (generation{}) {
			return pairAlready, nil
		}
		if intent == establishPair {
			return 0, nil
		}
	} else if intent == replacePair && a.result.outcome == recovery {
		return 0, nil
	}
	return pairDeclined, nil
}
