package relaywire

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"math"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

func sample() Register {
	return Register{
		Mode: Create, Use: Once, Token: Token{Value: [32]byte{1}},
		Created: 1234, Expiry: 1834,
	}
}

// Independently decode the frozen plaintext from each protected leg.
// The relayleg suite verifies the corresponding ciphertext and AD.
func TestRelayFrames(t *testing.T) {
	a := require.New(t)
	var vectors struct {
		Format string `json:"format"`
		Cases  []struct {
			ID       string `json:"id"`
			Expected []struct {
				Kind string `json:"kind"`
				Raw  string `json:"plaintext_hex"`
			} `json:"expected"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile("../../docs/rfc/testdata/v3/relay-records.json")
	a.NoError(err)
	a.NoError(json.Unmarshal(raw, &vectors))
	a.Equal("kamune-vectors/1", vectors.Format)
	a.Len(vectors.Cases, 4)
	count := 0
	var issued Registered
	for _, group := range vectors.Cases {
		var request Register
		for _, point := range group.Expected {
			count++
			body, err := hex.DecodeString(point.Raw)
			a.NoError(err)
			f, err := Parse(body)
			a.NoError(err, "%s %s", group.ID, point.Kind)
			switch x := f.(type) {
			case Register:
				request = x
				a.LessOrEqual(len(body), MaxRegister)
				switch point.Kind {
				case "create":
					a.True(x.Mode == Create && x.Use == Once)
				case "join":
					a.True(x.Mode == Join && x.Use == Once)
					a.True(x.Instance == issued.Instance && x.Expiry == issued.Expiry)
				case "listen":
					a.True(x.Mode == Create && x.Use == Reusable)
				default:
					t.Fatal("unexpected registration kind")
				}
			case Registered:
				a.LessOrEqual(len(body), MaxReply)
				a.NoError(request.Check(x))
				a.EqualValues(600, x.TTL)
				a.EqualValues(3600, x.SessionTTL)
				if point.Kind == "registered" && request.Mode == Create {
					issued = x
					a.Less(x.Expiry, request.Expiry)
				}
			case Matched:
				a.Equal("matched", point.Kind)
				a.True(x.Instance == issued.Instance && x.Expiry == issued.Expiry)
			case Refused:
				a.Equal("refused", point.Kind)
				a.Equal(NotFound, x.Reason)
			case Message:
				a.EqualValues(3, x.Data[0])
				a.Equal(map[string]byte{"client_hello": 1, "server_hello": 2}[point.Kind], x.Data[1])
			case Ping:
				a.Equal("ping", point.Kind)
			case Pong:
				a.Equal("pong", point.Kind)
			default:
				t.Fatal("unexpected frame")
			}
			out, err := Marshal(f)
			a.NoError(err)
			a.True(bytes.Equal(out, body))
			a.Equal("[redacted]", fmt.Sprintf("%#v", f))
			a.Equal("[redacted]", slog.AnyValue(f).Resolve().String())
			data, err := json.Marshal(f)
			a.NoError(err)
			a.Equal("\"[redacted]\"", string(data))
		}
	}
	a.Equal(19, count)
}

func TestRelayRegistration(t *testing.T) {
	a := require.New(t)
	req := sample()
	ack := Registered{Token: req.Token, Use: Once, Expiry: req.Expiry - 1, Instance: [16]byte{1}}
	a.NoError(req.Check(ack))
	join := req
	join.Mode, join.Expiry, join.Instance = Join, ack.Expiry, ack.Instance
	a.NoError(join.Check(ack))
	for _, change := range []func(*Registered){
		func(r *Registered) { r.Token.Value[0]++ },
		func(r *Registered) { r.Instance[1]++ },
		func(r *Registered) { r.Expiry++ },
		func(r *Registered) { r.Expiry-- },
		func(r *Registered) { r.Use, r.Expiry, r.Instance = Reusable, 0, [16]byte{} },
	} {
		bad := ack
		change(&bad)
		a.ErrorIs(join.Check(bad), ErrRegistration)
	}
	for _, e := range []uint64{0, req.Created, req.Expiry + 1, math.MaxUint64} {
		bad := ack
		bad.Expiry = e
		a.ErrorIs(req.Check(bad), ErrRegistration)
	}
	for _, change := range []func(*Register){
		func(r *Register) { r.Token = Token{} },
		func(r *Register) { r.Mode = 0 },
		func(r *Register) { r.Mode = Join },
		func(r *Register) { r.Instance[0] = 1 },
		func(r *Register) { r.Use = 3 },
		func(r *Register) { r.Use = Reusable },
		func(r *Register) { r.Created = 0 },
		func(r *Register) { r.Expiry = r.Created },
		func(r *Register) { r.Expiry = r.Created + 86401 },
		func(r *Register) { r.Created, r.Expiry = math.MaxUint64-1, math.MaxUint64 },
	} {
		bad := req
		change(&bad)
		_, err := Marshal(bad)
		a.ErrorIs(err, ErrFrame)
	}
	for reason := NotFound; reason <= BadRegister; reason++ {
		frame, err := Parse([]byte{0x3a, 2, 8, byte(reason)})
		a.NoError(err)
		a.Equal(reason, frame.(Refused).Reason)
	}
}

func TestRelayCanonical(t *testing.T) {
	a := require.New(t)
	r := sample()
	valid, err := Marshal(r)
	a.NoError(err)
	nested := func(raw []byte) []byte { return protowire.AppendBytes([]byte{10}, raw) }
	for _, raw := range [][]byte{
		nil, {}, {0}, {50, 0}, {34, 0, 42, 0}, {34, 0, 34, 0}, {34, 0, 0}, {34, 128, 0},
		{34, 2, 8, 1}, {42, 0, 72, 1}, {26, 0}, {26, 2, 10, 0}, {26, 3, 10, 1},
		{58, 0}, {58, 2, 8, 0}, {58, 2, 8, 7}, {58, 3, 8, 129, 0}, {58, 4, 8, 1, 8, 2},
		{58, 6, 8, 129, 128, 128, 128, 16}, {58, 3, 10, 1, 1}, {66, 0}, {10, 0}, {18, 0},
		append(bytes.Clone(valid), 50, 0), nested(append(bytes.Clone(valid[2:]), 56, 1)),
		nested(append([]byte{16, 1}, valid[2:]...)),
		nested(append(bytes.Clone(valid[2:]), 50, 0)),
		nested(append(bytes.Clone(valid[2:]), 40, 0)),
		nested(append(bytes.Clone(valid[2:]), 50, 16, 0)),
	} {
		_, err := Parse(raw)
		a.ErrorIs(err, ErrFrame)
	}
	for _, n := range []int{0, 16, 31, 33} {
		base := protowire.AppendBytes([]byte{10}, bytes.Repeat([]byte{7}, n))
		_, err := Parse(nested(append(base, 16, 1, 24, 2)))
		a.ErrorIs(err, ErrFrame)
	}
	for i := range valid {
		_, err := Parse(valid[:i])
		a.ErrorIs(err, ErrFrame)
	}
}

func TestRelayFrameLimits(t *testing.T) {
	a := require.New(t)
	for _, n := range []int{1, 65447, 65511} {
		data := bytes.Repeat([]byte{0x8a}, n)
		raw, err := Marshal(Message{Data: data})
		a.NoError(err)
		if n == MaxMessage {
			a.Equal(MaxPlain, len(raw))
			a.Equal(math.MaxUint16, len(raw)+16)
		}
		f, err := Parse(raw)
		a.NoError(err)
		clear(raw)
		a.True(bytes.Equal(data, f.(Message).Data))
	}
	_, err := Marshal(Message{Data: make([]byte, MaxMessage+1)})
	a.ErrorIs(err, ErrFrame)
	_, err = Parse(make([]byte, MaxPlain+1))
	a.ErrorIs(err, ErrFrame)
}

func FuzzRelayFrame(f *testing.F) {
	for _, x := range []Frame{sample(), Ping{}, Message{Data: []byte{1}}, Refused{Reason: NotFound}} {
		raw, err := Marshal(x)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		frame, err := Parse(raw)
		if err != nil {
			return
		}
		out, err := Marshal(frame)
		a := require.New(t)
		a.NoError(err)
		a.True(bytes.Equal(raw, out))
	})
}

func BenchmarkRelayFrames(b *testing.B) {
	for name, f := range map[string]Frame{
		"register": sample(), "ping": Ping{}, "message": Message{Data: make([]byte, 65447)},
	} {
		b.Run(name, func(b *testing.B) {
			raw, err := Marshal(f)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Parse(raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
