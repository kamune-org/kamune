package peer

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/kamune-org/kamune/internal/box/pb"
	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
)

type recordVector struct {
	ID    string `json:"id"`
	Input struct {
		Handshake string `json:"handshake"`
		Direction byte   `json:"direction,string"`
		Sequence  uint64 `json:"sequence,string"`
		Route     int32  `json:"route,string"`
		Seconds   int64  `json:"seconds,string"`
		Nanos     int64  `json:"nanos,string"`
		ID        string `json:"id_hex"`
		Data      string `json:"data_hex"`
		Padding   string `json:"padding_hex"`
	} `json:"input"`
	Expected struct {
		Session   string `json:"session_id"`
		Key       string `json:"key_hex"`
		AD        string `json:"ad_hex"`
		Nonce     string `json:"nonce_hex"`
		Metadata  string `json:"metadata_hex"`
		Signed    string `json:"sign_input_hex"`
		Signature string `json:"signature_hex"`
		Plaintext string `json:"plaintext_hex"`
		Wire      string `json:"wire_hex"`
	} `json:"expected"`
}

type recordStream struct {
	key       peercred.Key
	direction *direction
	raw       []byte
}

// Follow the successful peer.new transcript as one connection. Use its
// derived keys and the two synthetic signing seeds, never expected keys.
func recordedStreams(t testing.TB) map[byte]recordStream {
	t.Helper()
	a := require.New(t)
	v := recorded(t)
	keys, err := v.replay(t, confirm).derive()
	a.NoError(err)
	t.Cleanup(keys.discard)
	return map[byte]recordStream{
		c2s: {v.key(t, "initiator"), testDirection(t, keys.id, c2s, keys.c2s), keys.c2s},
		s2c: {v.key(t, "responder"), testDirection(t, keys.id, s2c, keys.s2c), keys.s2c},
	}
}

type recordCase struct {
	id    string
	code  byte
	route pb.Route
}

var recordCases = []recordCase{
	{"peer.c2s.chat", c2s, chat},
	{"peer.s2c.chat", s2c, chat},
	{"peer.c2s.ping", c2s, ping},
	{"peer.s2c.pong", s2c, pong},
	{"peer.c2s.close", c2s, closeChat},
}

func signBytes(meta, data []byte) []byte {
	msg := binary.AppendUvarint(domain.PeerFrameSign.Prefix(), uint64(len(meta)))
	return append(append(msg, meta...), data...)
}

func captureRecords(t testing.TB) []recordVector {
	t.Helper()
	a := require.New(t)
	streams := recordedStreams(t)
	var echo [8]byte
	rand.Read(echo[:])
	var result []recordVector
	for i, tc := range recordCases {
		stream := streams[tc.code]
		d := stream.direction
		v := recordVector{ID: tc.id}
		in, out := &v.Input, &v.Expected
		in.Handshake = "peer.new"
		in.Route = int32(tc.route)
		in.Direction = tc.code
		in.Sequence = d.count + 1
		in.Seconds = int64(i)
		in.Nanos = int64(i) * 123
		data := [][]byte{[]byte("Hello, Robin."), []byte("Hi, Sam."), echo[:], echo[:], nil}[i]
		plain, err := d.prepare(stream.key, tc.route, data, time.Unix(in.Seconds, in.Nanos))
		a.NoError(err)
		body, err := parseEnvelope(plain)
		a.NoError(err)
		meta, err := parseMetadata(body.Metadata, in.Sequence)
		a.NoError(err)
		id, err := messageEncoding.DecodeString(meta.ID)
		a.NoError(err)
		in.ID = hex.EncodeToString(id)
		in.Data = hex.EncodeToString(data)
		in.Padding = hex.EncodeToString(body.Padding)
		out.Session = string(d.id)
		out.Key = hex.EncodeToString(stream.raw)
		out.AD = hex.EncodeToString(d.ad(in.Sequence))
		nonce := recordNonce(in.Sequence)
		out.Nonce = hex.EncodeToString(nonce[:])
		out.Metadata = hex.EncodeToString(body.Metadata)
		out.Signed = hex.EncodeToString(signBytes(body.Metadata, body.Data))
		out.Signature = hex.EncodeToString(body.Signature)
		out.Plaintext = hex.EncodeToString(plain)
		wire, err := d.seal(plain)
		a.NoError(err)
		out.Wire = hex.EncodeToString(wire)
		result = append(result, v)
	}
	return result
}

func TestRecordVectors(t *testing.T) {
	a := require.New(t)
	cases := readVectors(t, "records", func() []recordVector { return captureRecords(t) })
	a.Len(cases, len(recordCases))
	senders, receivers := recordedStreams(t), recordedStreams(t)
	ids := make(map[string]bool)
	var echo []byte
	for i, v := range cases {
		t.Run(v.ID, func(t *testing.T) {
			a := require.New(t)
			in, out := v.Input, v.Expected
			tc := recordCases[i]
			a.Equal(tc.id, v.ID)
			a.Equal("peer.new", in.Handshake)
			a.Equal(tc.code, in.Direction)
			a.EqualValues(tc.route, in.Route)
			stream := senders[in.Direction]
			d := stream.direction
			a.Equal(d.count+1, in.Sequence)
			a.Equal(out.Session, string(d.id))
			a.Equal(fromHex(t, out.Key), stream.raw)
			a.False(ids[in.ID])
			ids[in.ID] = true
			id := fromHex(t, in.ID)
			a.Len(id, 16)
			meta, err := encodeMetadata([16]byte(id), time.Unix(in.Seconds, in.Nanos), in.Sequence, tc.route)
			a.NoError(err)
			a.Equal(fromHex(t, out.Metadata), meta)
			data, err := hex.DecodeString(in.Data)
			a.NoError(err)
			if tc.route == ping {
				echo = bytes.Clone(data)
			}
			if tc.route == pong {
				a.Equal(echo, data)
			}
			a.Equal(fromHex(t, out.Signed), signBytes(meta, data))
			sig, err := stream.key.SignFrame(meta, data)
			a.NoError(err)
			a.Equal(fromHex(t, out.Signature), sig)
			pad, err := hex.DecodeString(in.Padding)
			a.NoError(err)
			plain, err := proto.MarshalOptions{Deterministic: true}.Marshal(&pb.SignedTransport{
				Metadata: meta, Data: data, Signature: sig, Padding: pad,
			})
			a.NoError(err)
			a.Equal(fromHex(t, out.Plaintext), plain)
			nonce := recordNonce(in.Sequence)
			a.Equal(fromHex(t, out.Nonce), nonce[:])
			a.Equal(fromHex(t, out.AD), d.ad(in.Sequence))
			wire, err := d.seal(plain)
			a.NoError(err)
			a.Len(wire, len(plain)+16)
			a.Equal(fromHex(t, out.Wire), wire)

			// Decode the frozen input independently of the new encoding.
			recv := receivers[in.Direction].direction
			rec, err := recv.open(stream.key.Identity(), fromHex(t, out.Wire), true)
			a.NoError(err)
			a.Equal(in.Sequence, rec.metadata.Sequence)
			a.Equal(tc.route, rec.metadata.Route)
			a.True(bytes.Equal(data, rec.data))
			if tc.route == chat {
				s := rec.signed
				a.NotNil(s)
				a.Equal(stream.key.Identity(), s.Signer)
				a.Equal(meta, s.Metadata)
				a.True(bytes.Equal(data, s.Data))
				a.Equal(sig, s.Signature)
				input := binary.AppendUvarint(bytes.Clone(s.Context), uint64(len(s.Metadata)))
				input = append(input, s.Metadata...)
				a.Equal(fromHex(t, out.Signed), append(input, s.Data...))
			} else {
				a.Nil(rec.signed)
			}
		})
	}
}
