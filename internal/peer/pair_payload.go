package peer

import (
	"crypto/sha512"
	"errors"

	"github.com/kamune-org/kamune/internal/peercred"
)

var (
	ErrPairPayload = errors.New("invalid pairing payload")
	ErrPairState   = errors.New("invalid pairing state")
	ErrPairConfirm = errors.New("invalid pairing confirmation")
	ErrPairStale   = errors.New("stale pairing operation")
)

type pairCode byte
type pairIntent byte
type pairPosition byte
type pairResult byte

const (
	pairRequest       pairCode = 0x01
	pairProposal      pairCode = 0x02
	pairAuthorization pairCode = 0x03
	pairConfirmation  pairCode = 0x04
	pairOutcome       pairCode = 0x05
	pairCancellation  pairCode = 0x06

	establishPair pairIntent = 0x01
	replacePair   pairIntent = 0x02

	pairLo pairPosition = 0x01
	pairHi pairPosition = 0x02

	pairDeclined pairResult = 0x01
	pairBusy     pairResult = 0x02
	pairAlready  pairResult = 0x03
	pairStale    pairResult = 0x04

	authorizationSize = 2 + generationSize + peercred.ProofSize
	confirmationSize  = 2 + generationSize + sha512.Size
)

func (i pairIntent) valid() bool {
	return i == establishPair || i == replacePair
}

func (p pairPosition) valid() bool {
	return p == pairLo || p == pairHi
}

func (p pairPosition) other() pairPosition {
	switch p {
	case pairLo:
		return pairHi
	case pairHi:
		return pairLo
	default:
		return 0
	}
}

type pairPayload struct {
	body       []byte
	generation generation
	code       pairCode
	intent     pairIntent
	signer     pairPosition
	result     pairResult
}

// Zero on an outcome or cancellation has one possible interpretation.
// Only the owner of a sole pre-proposal request can accept it.
func (m pairPayload) size() int {
	gen := m.generation != (generation{})
	switch m.code {
	case pairRequest, pairProposal:
		if m.intent.valid() && m.signer == 0 && m.result == 0 &&
			len(m.body) == 0 && gen == (m.code == pairProposal) {
			if gen {
				return 2 + generationSize
			}
			return 2
		}
	case pairAuthorization, pairConfirmation:
		if gen && m.intent == 0 && m.signer.valid() && m.result == 0 {
			if m.code == pairAuthorization && len(m.body) == peercred.ProofSize {
				return authorizationSize
			}
			if m.code == pairConfirmation && len(m.body) == sha512.Size {
				return confirmationSize
			}
		}
	case pairOutcome, pairCancellation:
		if m.intent == 0 && m.signer == 0 && len(m.body) == 0 {
			if m.code == pairCancellation && m.result == 0 {
				return 1 + generationSize
			}
			if m.code == pairOutcome && m.result >= pairDeclined &&
				m.result <= pairStale {
				return 2 + generationSize
			}
		}
	}
	return 0
}

func (m pairPayload) encode() ([]byte, error) {
	n := m.size()
	if n == 0 {
		return nil, ErrPairPayload
	}
	buf := make([]byte, 1, n)
	buf[0] = byte(m.code)
	if m.intent != 0 {
		buf = append(buf, byte(m.intent))
	}
	if m.code != pairRequest {
		buf = append(buf, m.generation[:]...)
	}
	if m.signer != 0 {
		buf = append(buf, byte(m.signer))
		buf = append(buf, m.body...)
	}
	if m.result != 0 {
		buf = append(buf, byte(m.result))
	}
	return buf, nil
}

// The body borrows the input until dispatch. Retain the exact complete
// authorization bytes separately when accepting a proof.
func parsePairPayload(raw []byte) (pairPayload, error) {
	if len(raw) < 2 || len(raw) > authorizationSize {
		return pairPayload{}, ErrPairPayload
	}
	m := pairPayload{code: pairCode(raw[0])}
	switch m.code {
	case pairRequest, pairProposal:
		m.intent = pairIntent(raw[1])
		copy(m.generation[:], raw[2:])
	case pairAuthorization, pairConfirmation, pairOutcome:
		if len(raw) < 2+generationSize {
			return pairPayload{}, ErrPairPayload
		}
		m.generation = generation(raw[1:])
		if m.code == pairOutcome {
			m.result = pairResult(raw[1+generationSize])
		} else {
			m.signer = pairPosition(raw[1+generationSize])
			m.body = raw[2+generationSize:]
		}
	case pairCancellation:
		copy(m.generation[:], raw[1:])
	}
	if m.size() != len(raw) {
		return pairPayload{}, ErrPairPayload
	}
	return m, nil
}
