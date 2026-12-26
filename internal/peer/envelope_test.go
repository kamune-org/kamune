package peer

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/kamune-org/kamune/internal/box/pb"
	"github.com/kamune-org/kamune/internal/peercred"
)

func TestPaddingBoundaries(t *testing.T) {
	a := require.New(t)
	space := make([]byte, maxPlaintext)
	for gap := range maxPlaintext + 1 {
		n, ok := padding(gap)
		switch gap {
		case 1, 2, 130, 16387:
			a.False(ok)
		default:
			a.True(ok)
			a.Equal(gap, proto.Size(&pb.SignedTransport{Padding: space[:n]}))
		}
	}
	for i, size := range buckets {
		n, err := choosePadding(size, 0)
		a.NoError(err)
		a.Zero(n)
		for _, gap := range []int{1, 2, 130, 16387} {
			if size-gap <= 0 || (i > 0 && size-gap <= buckets[i-1]) {
				continue
			}
			n, err = choosePadding(size-gap, 0)
			if i == len(buckets)-1 {
				a.ErrorIs(err, ErrTooLarge)
			} else {
				a.NoError(err)
				a.Equal(buckets[i+1], size-gap+1+protowire.SizeBytes(n))
			}
		}
	}
	_, err := choosePadding(maxPlaintext+1, 0)
	a.ErrorIs(err, ErrTooLarge)
	counts := map[int]int{}
	for draw := range 100 {
		n, err := choosePadding(100, draw)
		a.NoError(err)
		counts[100+1+protowire.SizeBytes(n)]++
	}
	a.Equal(map[int]int{512: 80, 1024: 15, 4096: 4, 16384: 1}, counts)
	// The smallest possible size here skips the 512-byte bucket.
	for _, draw := range []int{0, 80, 95, 99} {
		n, err := choosePadding(510, draw)
		a.NoError(err)
		a.Equal(map[int]int{0: 1024, 80: 4096, 95: 16384, 99: 32768}[draw], 511+protowire.SizeBytes(n))
	}
}

func TestVerifyEnvelope(t *testing.T) {
	a := require.New(t)
	key := freshKey(t)
	other := freshKey(t)
	for _, route := range []pb.Route{chat, closeChat, ping, pong, sessionData, capabilities, pairing} {
		raw, err := encodeMetadata([16]byte{4}, time.Unix(0, 0), 1, route)
		a.NoError(err)
		data := []byte("12345678")
		if route == closeChat {
			data = nil
		}
		buf, err := envelope(key, raw, data)
		a.NoError(err)
		a.True(allowedSize(len(buf)))
		m, body, err := verifyEnvelope(key.Identity(), buf, 1)
		a.NoError(err)
		a.Equal(route, m.Route)
		a.Equal(raw, body.Metadata)
		a.Equal(data, body.Data)
		if route == closeChat {
			a.Equal(byte(0x12), buf[0])
		}
		_, _, err = verifyEnvelope(other.Identity(), buf, 1)
		a.ErrorIs(err, peercred.ErrFrameSignature)
		_, _, err = verifyEnvelope(key.Identity(), buf, 2)
		a.ErrorIs(err, ErrSequence)
		body.Signature[0] ^= 1
		_, _, err = verifyEnvelope(key.Identity(), buf, 1)
		a.ErrorIs(err, peercred.ErrFrameSignature)
	}
	raw, err := encodeMetadata([16]byte{}, time.Unix(1, 0), 1, chat)
	a.NoError(err)
	_, err = envelope(key, raw, make([]byte, maxPlaintext))
	a.ErrorIs(err, ErrTooLarge)
}

func TestRejectEnvelopeEncoding(t *testing.T) {
	a := require.New(t)
	field := func(tag byte, n int) []byte { return protowire.AppendBytes([]byte{tag}, make([]byte, n)) }
	sig, md := field(18, 64), field(26, 34)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	good := join(sig, md)
	padded := func(prefix []byte) []byte {
		n, ok := padding(512 - len(prefix))
		a.True(ok)
		return join(prefix, field(34, n))
	}
	_, err := parseEnvelope(padded(good))
	a.NoError(err)
	for name, prefix := range map[string][]byte{
		"no-signature": md, "no-metadata": sig, "short-signature": join(field(18, 63), md),
		"empty-data":          join(field(10, 0), good),
		"duplicate-signature": join(sig, good),
		"duplicate-metadata":  join(good, md),
		"wrong-order":         join(md, sig),
		"reserved":            join(good, field(42, 1)),
		"wrong-type":          join(good, []byte{32, 1}),
		"repeated-padding":    join(good, field(34, 2)),
		"empty-padding":       join(good, field(34, 0)),
		"long-tag":            join([]byte{0x92, 0}, good[1:]),
		"long-length":         join([]byte{18, 0xc0, 0}, good[2:]),
		"overflow":            join(good, []byte{34}, bytes.Repeat([]byte{255}, 10)),
		"overrun":             join(good, []byte{34, 0xff, 0x7f}),
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			got, err := parseEnvelope(padded(prefix))
			a.ErrorIs(err, ErrEnvelope)
			a.Nil(got)
		})
	}
	for _, size := range buckets {
		n, ok := padding(size - len(good))
		a.True(ok)
		raw := join(good, field(34, n))
		_, err := parseEnvelope(raw)
		a.NoError(err)
		_, err = parseEnvelope(raw[1:])
		a.ErrorIs(err, ErrEnvelope)
		_, err = parseEnvelope(append(raw, 0))
		a.ErrorIs(err, ErrEnvelope)
	}
}

func FuzzEnvelope(f *testing.F) {
	sign := protowire.AppendBytes([]byte{18}, make([]byte, 64))
	raw := append(sign, protowire.AppendBytes([]byte{26}, make([]byte, 34))...)
	n, _ := padding(512 - len(raw))
	f.Add(append(raw, protowire.AppendBytes([]byte{34}, make([]byte, n))...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if body, err := parseEnvelope(data); err == nil {
			a := require.New(t)
			encoded, err := proto.Marshal(body)
			a.NoError(err)
			a.Equal(data, encoded)
		}
	})
}
