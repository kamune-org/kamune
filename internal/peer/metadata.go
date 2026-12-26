package peer

import (
	"bytes"
	"encoding/base32"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/kamune-org/kamune/internal/box/pb"
)

var (
	ErrEnvelope  = errors.New("invalid peer record encoding")
	ErrMessageID = errors.New("invalid peer message ID")
	ErrTimestamp = errors.New("invalid peer timestamp")
	ErrSequence  = errors.New("unexpected peer sequence")
	ErrRoute     = errors.New("invalid peer route")
	ErrControl   = errors.New("invalid peer control payload")

	messageEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)
)

const (
	chat         = pb.Route_ROUTE_EXCHANGE_MESSAGES
	closeChat    = pb.Route_ROUTE_CLOSE_TRANSPORT
	ping         = pb.Route_ROUTE_PING
	pong         = pb.Route_ROUTE_PONG
	sessionData  = pb.Route_ROUTE_SESSION_DATA
	capabilities = pb.Route_ROUTE_CAPABILITIES
	pairing      = pb.Route_ROUTE_PAIRING
)

// These schemas have only ordered, singular fields. Exact equality
// with the deterministic encoding catches duplicates, narrowing,
// nonminimal varints and explicit defaults. Unknowns must be rejected
// separately since protobuf preserves them. Keep the original bytes for
// signature checks and evidence, even after this comparison.
func canonical(raw []byte, msg proto.Message) bool {
	if len(msg.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	again, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	return err == nil && bytes.Equal(raw, again)
}

func validateMetadata(m *pb.Metadata, expected uint64) error {
	if len(m.ID) != 26 {
		return ErrMessageID
	}
	id, err := messageEncoding.DecodeString(m.ID)
	if err != nil || len(id) != 16 || messageEncoding.EncodeToString(id) != m.ID {
		return ErrMessageID
	}
	if m.Timestamp.CheckValid() != nil ||
		len(m.Timestamp.ProtoReflect().GetUnknown()) != 0 {
		return ErrTimestamp
	}
	if expected == 0 || m.Sequence != expected {
		return ErrSequence
	}
	switch m.Route {
	case chat, closeChat, ping, pong, sessionData, capabilities, pairing:
		return nil
	default:
		return ErrRoute
	}
}

func encodeMetadata(
	id [16]byte, stamp time.Time, sequence uint64, route pb.Route,
) ([]byte, error) {
	m := &pb.Metadata{
		ID:        messageEncoding.EncodeToString(id[:]),
		Timestamp: timestamppb.New(stamp),
		Sequence:  sequence, Route: route,
	}
	if err := validateMetadata(m, sequence); err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(m)
}

// The ID, timestamp, sequence and route occupy at most 28, 19, 11 and
// 2 bytes respectively, including their tags and length prefixes.
const maxMetadata = 60

func parseMetadata(raw []byte, expected uint64) (*pb.Metadata, error) {
	if len(raw) > maxMetadata {
		return nil, ErrEnvelope
	}
	var m pb.Metadata
	if err := proto.Unmarshal(raw, &m); err != nil {
		return nil, ErrEnvelope
	}
	if err := validateMetadata(&m, expected); err != nil {
		return nil, err
	}
	if !canonical(raw, &m) {
		return nil, ErrEnvelope
	}
	return &m, nil
}

func validateControl(route pb.Route, data []byte) error {
	switch route {
	case ping, pong:
		if len(data) != 8 {
			return ErrControl
		}
	case closeChat:
		if len(data) != 0 {
			return ErrControl
		}
	case chat, sessionData, capabilities, pairing:
		return nil
	default:
		return ErrRoute
	}
	return nil
}
