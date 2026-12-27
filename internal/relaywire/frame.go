// Package relaywire implements the RFC009 v3 relay envelope used by
// both ends of a protected leg. Peers interpret the payload of Message.
package relaywire

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"

	"github.com/kamune-org/kamune/internal/relaywire/pb"
)

const (
	MaxPlain    = math.MaxUint16 - 16
	MaxMessage  = MaxPlain - 8
	MaxRegister = 80
	MaxReply    = 79
)

var (
	ErrFrame        = errors.New("invalid relay frame")
	ErrRegistration = errors.New("inconsistent relay registration")
)

type Mode = pb.Mode
type Use = pb.Use
type Reason = pb.Refused_Reason

const (
	Create   = pb.Mode_MODE_CREATE
	Join     = pb.Mode_MODE_JOIN
	Once     = pb.Use_USE_ONE_TIME
	Reusable = pb.Use_USE_REUSABLE

	NotFound    = pb.Refused_TOKEN_NOT_FOUND
	InUse       = pb.Refused_TOKEN_IN_USE
	Invalid     = pb.Refused_TOKEN_INVALID
	Full        = pb.Refused_SESSION_FULL
	Expired     = pb.Refused_SESSION_EXPIRED
	BadRegister = pb.Refused_BAD_REGISTER
)

// Only concrete, validated envelopes cross the record boundary.
// The generated messages stay inside the codec.
type Frame interface{ relayFrame() }

type redacted struct{}

func (redacted) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[redacted]")
}

func (redacted) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func (redacted) MarshalText() ([]byte, error) {
	return []byte("[redacted]"), nil
}

type envelope struct{ redacted }

func (envelope) relayFrame() {}

type Token struct {
	redacted
	Value [32]byte
}

type Register struct {
	envelope
	Created, Expiry uint64
	Token           Token
	Instance        [16]byte
	Mode            Mode
	Use             Use
}

type Registered struct {
	envelope
	Expiry          uint64
	Token           Token
	Instance        [16]byte
	TTL, SessionTTL uint32
	Use             Use
}

type Refused struct {
	envelope
	Reason Reason
}

type Matched struct {
	envelope
	Expiry            uint64
	Instance, MatchID [16]byte
}

type Message struct {
	envelope
	Data []byte
}

type Ping struct{ envelope }
type Pong struct{ envelope }

// Wire validity only. Each owner separately enforces the original
// invitation clock at receipt, service commit and local acceptance.
func (r Register) Valid() bool {
	if r.Mode != Create && r.Mode != Join || r.Token == (Token{}) {
		return false
	}
	hasID := r.Instance != ([16]byte{})
	switch r.Use {
	case Once:
		return hasID == (r.Mode == Join) && r.Created != 0 &&
			r.Expiry > r.Created && r.Expiry <= math.MaxInt64 &&
			r.Expiry-r.Created <= 86400
	case Reusable:
		return !hasID && r.Created == 0 && r.Expiry == 0
	default:
		return false
	}
}

func (r Registered) valid() bool {
	if r.Token == (Token{}) {
		return false
	}
	if r.Use == Reusable {
		return r.Instance == ([16]byte{}) && r.Expiry == 0
	}
	return r.Use == Once && r.Instance != ([16]byte{}) &&
		r.Expiry > 0 && r.Expiry <= math.MaxInt64
}

// Only initial creation can shorten an invitation and assign an
// instance. The offer TTL and the paired session TTL remain separate.
func (r Register) Check(reply Registered) error {
	if !r.Valid() || !reply.valid() || reply.Token != r.Token ||
		reply.Use != r.Use {
		return ErrRegistration
	}
	if r.Use == Once {
		if reply.Expiry <= r.Created || reply.Expiry > r.Expiry ||
			r.Mode == Join && (r.Instance != reply.Instance ||
				r.Expiry != reply.Expiry) {
			return ErrRegistration
		}
	}
	return nil
}
