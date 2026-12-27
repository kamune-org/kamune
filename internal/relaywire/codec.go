package relaywire

import (
	"bytes"

	"google.golang.org/protobuf/proto"

	"github.com/kamune-org/kamune/internal/relaywire/pb"
)

func instance(id [16]byte) []byte {
	if id == ([16]byte{}) {
		return nil
	}
	return id[:]
}

// One frame per encrypted record, before any transport-specific
// ceiling. Refuse invalid local input before spending a sequence.
func Marshal(f Frame) ([]byte, error) {
	var wire pb.Frame
	switch v := f.(type) {
	case Register:
		if !v.Valid() {
			return nil, ErrFrame
		}
		wire.Kind = &pb.Frame_Register{Register: &pb.Register{
			Token: v.Token.Value[:], Mode: v.Mode, Use: v.Use,
			Created: v.Created, Expiry: v.Expiry, Instance: instance(v.Instance),
		}}
	case Registered:
		if !v.valid() {
			return nil, ErrFrame
		}
		wire.Kind = &pb.Frame_Registered{Registered: &pb.Registered{
			Token: v.Token.Value[:], TtlSeconds: v.TTL,
			SessionTtlSeconds: v.SessionTTL, Use: v.Use,
			Expiry: v.Expiry, Instance: instance(v.Instance),
		}}
	case Message:
		if len(v.Data) == 0 || len(v.Data) > MaxMessage {
			return nil, ErrFrame
		}
		wire.Kind = &pb.Frame_Msg{Msg: &pb.Message{Data: v.Data}}
	case Ping:
		wire.Kind = &pb.Frame_Ping{Ping: &pb.Ping{}}
	case Pong:
		wire.Kind = &pb.Frame_Pong{Pong: &pb.Pong{}}
	case Refused:
		if v.Reason < NotFound || v.Reason > BadRegister {
			return nil, ErrFrame
		}
		wire.Kind = &pb.Frame_Refused{Refused: &pb.Refused{Reason: v.Reason}}
	case Matched:
		if v.MatchID == ([16]byte{}) || v.Instance == ([16]byte{}) ||
			v.Expiry == 0 || v.Expiry > 1<<63-1 {
			return nil, ErrFrame
		}
		wire.Kind = &pb.Frame_Matched{Matched: &pb.Matched{
			Instance: v.Instance[:], Expiry: v.Expiry, MatchId: v.MatchID[:],
		}}
	default:
		return nil, ErrFrame
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(&wire)
}

// The unique canonical encoding of the validated value must equal the
// entire input. This also rejects nested unknowns, oversized or short
// byte strings, merged alternatives, explicit defaults and narrowing.
func Parse(raw []byte) (Frame, error) {
	if len(raw) == 0 || len(raw) > MaxPlain {
		return nil, ErrFrame
	}
	var wire pb.Frame
	options := proto.UnmarshalOptions{DiscardUnknown: true, RecursionLimit: 4}
	if err := options.Unmarshal(raw, &wire); err != nil {
		return nil, ErrFrame
	}
	var f Frame
	switch v := wire.Kind.(type) {
	case *pb.Frame_Register:
		p := v.Register
		r := Register{Mode: p.Mode, Use: p.Use, Created: p.Created, Expiry: p.Expiry}
		copy(r.Token.Value[:], p.Token)
		clear(p.Token)
		copy(r.Instance[:], p.Instance)
		f = r
	case *pb.Frame_Registered:
		p := v.Registered
		r := Registered{Use: p.Use, TTL: p.TtlSeconds,
			SessionTTL: p.SessionTtlSeconds, Expiry: p.Expiry}
		copy(r.Token.Value[:], p.Token)
		clear(p.Token)
		copy(r.Instance[:], p.Instance)
		f = r
	case *pb.Frame_Msg:
		f = Message{Data: v.Msg.Data}
	case *pb.Frame_Ping:
		f = Ping{}
	case *pb.Frame_Pong:
		f = Pong{}
	case *pb.Frame_Refused:
		f = Refused{Reason: v.Refused.Reason}
	case *pb.Frame_Matched:
		m := Matched{Expiry: v.Matched.Expiry}
		copy(m.MatchID[:], v.Matched.MatchId)
		copy(m.Instance[:], v.Matched.Instance)
		f = m
	default:
		return nil, ErrFrame
	}
	canonical, err := Marshal(f)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, ErrFrame
	}
	return f, nil
}
