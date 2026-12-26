package peer

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/kamune-org/kamune/internal/box/pb"
)

type component struct {
	ID       string         `json:"id"`
	Input    jsontext.Value `json:"input"`
	Expected jsontext.Value `json:"expected"`
}

func components(t testing.TB, prefix string, count int) []component {
	t.Helper()
	a := require.New(t)
	raw, err := os.ReadFile(vectorDir + "components.json")
	a.NoError(err)
	var data vectors[component]
	a.NoError(json.Unmarshal(raw, &data))
	a.Equal(vectorFormat, data.Format)
	var out []component
	for _, tc := range data.Cases {
		if strings.HasPrefix(tc.ID, prefix) {
			out = append(out, tc)
		}
	}
	a.Len(out, count)
	return out
}

func metadataCase(t testing.TB, tc component) ([]byte, error) {
	t.Helper()
	a := require.New(t)
	var input, want map[string]string
	a.NoError(json.Unmarshal(tc.Input, &input))
	a.NoError(json.Unmarshal(tc.Expected, &want))
	if want["action"] == "abort" {
		failures := map[string]error{"id": ErrMessageID, "timestamp": ErrTimestamp}
		a.Contains(failures, want["failure"])
		return fromHex(t, input["metadata_hex"]), failures[want["failure"]]
	}
	a.Equal("accept", want["action"])
	number := func(s string) int64 {
		n, err := strconv.ParseInt(input[s], 10, 64)
		a.NoError(err)
		return n
	}
	id := fromHex(t, input["id_hex"])
	a.Len(id, 16)
	raw, err := encodeMetadata([16]byte(id), time.Unix(number("seconds"), number("nanos")),
		uint64(number("sequence")), pb.Route(number("route")))
	a.NoError(err)
	a.Equal(fromHex(t, want["metadata_hex"]), raw)
	return raw, nil
}

func TestMetadataVectors(t *testing.T) {
	for _, tc := range components(t, "metadata.", 5) {
		t.Run(tc.ID, func(t *testing.T) {
			a := require.New(t)
			raw, want := metadataCase(t, tc)
			got, err := parseMetadata(raw, 1)
			a.ErrorIs(err, want)
			if want == nil {
				a.Equal(chat, got.Route)
			} else {
				a.Nil(got)
			}
		})
	}
}

func TestMetadataTimeAndRoute(t *testing.T) {
	a := require.New(t)
	for _, seconds := range []int64{-62135596800, -1, 0, 253402300799} {
		for _, nanos := range []int64{0, 999999999} {
			stamp := time.Unix(seconds, nanos)
			raw, err := encodeMetadata([16]byte{}, stamp, math.MaxUint64, pairing)
			a.NoError(err)
			if seconds == -1 && nanos > 0 {
				a.Len(raw, maxMetadata)
			}
			got, err := parseMetadata(raw, math.MaxUint64)
			a.NoError(err)
			a.True(stamp.Equal(got.Timestamp.AsTime()))
		}
	}
	for _, seconds := range []int64{-62135596801, 253402300800} {
		_, err := encodeMetadata([16]byte{}, time.Unix(seconds, 0), 1, chat)
		a.ErrorIs(err, ErrTimestamp)
	}
	for route := range 256 {
		raw, err := encodeMetadata([16]byte{}, time.Unix(0, 0), 1, pb.Route(route))
		switch route {
		case 7, 8, 9, 10, 13, 14, 15:
			a.NoError(err)
			m, err := parseMetadata(raw, 1)
			a.NoError(err)
			a.EqualValues(route, m.Route)
		default:
			a.ErrorIs(err, ErrRoute)
		}
	}
	_, err := encodeMetadata([16]byte{}, time.Unix(0, 0), 0, chat)
	a.ErrorIs(err, ErrSequence)
}

func TestRejectNoncanonicalMetadata(t *testing.T) {
	a := require.New(t)
	good, err := encodeMetadata([16]byte{}, time.Unix(0, 0), 1, chat)
	a.NoError(err)
	a.Len(good, 34)
	id, stamp, seq, route := good[:28], good[28:30], good[30:32], good[32:]
	join := func(fields ...[]byte) []byte { return bytes.Join(fields, nil) }
	inside := func(ts []byte) []byte {
		return join(id, protowire.AppendBytes([]byte{0x12}, ts), seq, route)
	}
	for i, field := range [][]byte{id, stamp, seq, route} {
		for _, replacement := range [][]byte{nil, join(field, field)} {
			fields := [][]byte{id, stamp, seq, route}
			fields[i] = replacement
			_, err := parseMetadata(join(fields...), 1)
			a.Error(err)
		}
	}
	for name, raw := range map[string][]byte{
		"order": join(stamp, id, seq, route), "trailing": join(good, []byte{0}),
		"unknown": join(good, []byte{40, 1}), "unknown timestamp": inside([]byte{24, 1}),
		"empty scalar": inside([]byte{8, 0}), "two seconds": inside([]byte{8, 1, 8, 2}),
		"nanos overflow":      inside(protowire.AppendVarint([]byte{16}, 1<<32|1)),
		"seconds below":       inside(protowire.AppendVarint([]byte{8}, math.MaxUint64-62135596800)),
		"seconds above":       inside(protowire.AppendVarint([]byte{8}, 253402300800)),
		"nonminimal sequence": join(id, stamp, []byte{24, 129, 0}, route),
		"nonminimal length":   join(id, []byte{18, 128, 0}, seq, route),
		"nonminimal tag":      join(id, stamp, seq, []byte{160, 0, 7}),
		"wrong type":          join(id, stamp, seq, []byte{34, 1, 7}),
		"wide route":          join(id, stamp, seq, protowire.AppendVarint([]byte{32}, 1<<32|7)),
		"sequence overflow":   join(id, stamp, []byte{24}, bytes.Repeat([]byte{255}, 10), route),
		"sequence zero":       join(id, stamp, []byte{24, 0}, route),
		"bad utf8":            join([]byte{10, 1, 255}, stamp, seq, route),
		"lowercase":           join(bytes.ToLower(id), stamp, seq, route),
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			got, err := parseMetadata(raw, 1)
			a.Error(err)
			a.Nil(got)
		})
	}
	_, err = parseMetadata(good, 2)
	a.ErrorIs(err, ErrSequence)
}

func TestControlLengths(t *testing.T) {
	a := require.New(t)
	for _, tc := range components(t, "control.", 4) {
		var input map[string]string
		var want struct {
			Action string `json:"action"`
		}
		a.NoError(json.Unmarshal(tc.Input, &input))
		a.NoError(json.Unmarshal(tc.Expected, &want))
		route, err := strconv.Atoi(input["route"])
		a.NoError(err)
		var payload []byte
		if raw := input["data_hex"]; raw != "" {
			payload = fromHex(t, raw)
		}
		err = validateControl(pb.Route(route), payload)
		if want.Action == "abort" {
			a.ErrorIs(err, ErrControl)
		} else {
			a.NoError(err)
		}
	}
	for _, route := range []pb.Route{ping, pong, closeChat} {
		for n := range 11 {
			err := validateControl(route, make([]byte, n))
			a.Equal((n == 8 && route != closeChat) || (n == 0 && route == closeChat), err == nil)
		}
	}
}

func FuzzMetadata(f *testing.F) {
	for _, tc := range components(f, "metadata.", 5) {
		raw, _ := metadataCase(f, tc)
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if m, err := parseMetadata(raw, 1); err == nil {
			a := require.New(t)
			again, err := proto.Marshal(m)
			a.NoError(err)
			a.Equal(raw, again)
		}
	})
}
