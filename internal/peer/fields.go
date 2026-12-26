package peer

import (
	"unicode/utf8"
)

// RFC007 plaintext offsets are relative to the end of the InitiatorAuth
// identity or the start of Confirm. No text normalization or trimming.
const (
	nameSlot       = 65
	textSize       = nameSlot + 33
	idSize         = 24
	generationSize = 32
	requestSize    = textSize + 1 + idSize + generationSize
	decisionSize   = 2 + textSize + generationSize
)

type display struct {
	name    string
	release string
}

func putSlot(dst []byte, s string) error {
	if len(s) >= len(dst) || !utf8.ValidString(s) {
		return ErrFrame
	}
	dst[0] = byte(len(s))
	copy(dst[1:], s)
	clear(dst[1+len(s):])
	return nil
}

func getSlot(src []byte) (string, error) {
	if len(src) == 0 || int(src[0]) >= len(src) {
		return "", ErrFrame
	}
	end := 1 + int(src[0])
	if !utf8.Valid(src[1:end]) {
		return "", ErrFrame
	}
	for _, padding := range src[end:] {
		if padding != 0 {
			return "", ErrFrame
		}
	}
	return string(src[1:end]), nil
}

func (d display) put(dst []byte) error {
	if err := putSlot(dst[:nameSlot], d.name); err != nil {
		return err
	}
	return putSlot(dst[nameSlot:textSize], d.release)
}

func getDisplay(src []byte) (display, error) {
	name, err := getSlot(src[:nameSlot])
	if err != nil {
		return display{}, err
	}
	release, err := getSlot(src[nameSlot:textSize])
	if err != nil {
		return display{}, err
	}
	return display{name, release}, nil
}

type sessionID string

func (id sessionID) valid() bool {
	if len(id) != idSize {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

type generation [generationSize]byte
type requestMode byte

const (
	wantNew       requestMode = 0x01
	wantRecovery  requestMode = 0x02
	continueOrNew requestMode = 0x03
	continueOnly  requestMode = 0x04
	wantFallback  requestMode = 0x05
)

type request struct {
	display
	id         sessionID
	generation generation
	mode       requestMode
}

func (r request) validID() bool {
	switch r.mode {
	case wantNew, wantRecovery:
		return r.id == ""
	case continueOrNew, continueOnly, wantFallback:
		return r.id.valid()
	default:
		return false
	}
}

func (r request) encode() ([]byte, error) {
	if !r.validID() || (r.id != "" && r.generation == (generation{})) {
		return nil, ErrFrame
	}
	buf := make([]byte, requestSize)
	if err := r.put(buf); err != nil {
		return nil, err
	}
	buf[textSize] = byte(r.mode)
	copy(buf[textSize+1:], r.id)
	copy(buf[textSize+1+idSize:], r.generation[:])
	return buf, nil
}

func parseRequest(buf []byte) (request, error) {
	if len(buf) != requestSize {
		return request{}, ErrFrame
	}
	d, err := getDisplay(buf)
	if err != nil {
		return request{}, err
	}
	r := request{display: d, mode: requestMode(buf[textSize])}
	id := [idSize]byte(buf[textSize+1:])
	if id != [idSize]byte{} {
		r.id = sessionID(id[:])
	}
	if !r.validID() {
		return request{}, ErrFrame
	}
	// A zero generation is evidence of absence for a later, authorized
	// comparison. It can never make a request with a prior ID eligible.
	copy(r.generation[:], buf[textSize+1+idSize:])
	return r, nil
}

type outcome byte

const (
	newSession outcome = 0x01
	continued  outcome = 0x02
	recovery   outcome = 0x03
	busy       outcome = 0x04
	stop       outcome = 0x05
)

type reason byte

const (
	genericRejection        reason = 0x01
	pairingMismatch         reason = 0x02
	continuationUnavailable reason = 0x03
	recoveryDeclined        reason = 0x04
	policyRefusal           reason = 0x05
)

type decision struct {
	display
	generation generation
	outcome    outcome
	reason     reason
}

func (d decision) valid() bool {
	switch d.outcome {
	case newSession, continued, recovery:
		return d.reason == 0
	case busy:
		return d.reason == 0 && d.display == (display{})
	case stop:
		return d.display == (display{}) &&
			d.reason >= genericRejection && d.reason <= policyRefusal &&
			(d.reason != genericRejection || d.generation == (generation{}))
	default:
		return false
	}
}

func (d decision) encode() ([]byte, error) {
	if !d.valid() {
		return nil, ErrFrame
	}
	buf := make([]byte, decisionSize)
	buf[0], buf[1] = byte(d.outcome), byte(d.reason)
	if err := d.put(buf[2:]); err != nil {
		return nil, err
	}
	copy(buf[2+textSize:], d.generation[:])
	return buf, nil
}

func parseDecision(buf []byte) (decision, error) {
	if len(buf) != decisionSize {
		return decision{}, ErrFrame
	}
	text, err := getDisplay(buf[2:])
	if err != nil {
		return decision{}, err
	}
	d := decision{display: text, outcome: outcome(buf[0]), reason: reason(buf[1])}
	copy(d.generation[:], buf[2+textSize:])
	if !d.valid() {
		return decision{}, ErrFrame
	}
	return d, nil
}

// permitsSuccess checks wire compatibility only. Retain all authenticated
// non-generic decisions for the durable generation check, even on refusal.
// Trust, ownership, suspension and fallback policies are separate gates.
func (r request) permitsSuccess(d decision) bool {
	if !d.valid() || !r.validID() {
		return false
	}
	same := d.generation == r.generation
	if r.id != "" && (!same || r.generation == (generation{})) {
		return false
	}
	switch r.mode {
	case wantNew:
		return same && d.outcome == newSession
	case wantRecovery:
		return !same && d.outcome == recovery
	case continueOrNew:
		return d.outcome == continued || d.outcome == newSession
	case continueOnly:
		return d.outcome == continued
	case wantFallback:
		return d.outcome == newSession
	default:
		return false
	}
}
