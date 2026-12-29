package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/box/pb"
	"github.com/kamune-org/kamune/internal/peercred"
)

func testDirection(t testing.TB, id sessionID, code byte, key []byte) *direction {
	t.Helper()
	a := require.New(t)
	d, err := newDirection(id, code, key)
	a.NoError(err)
	return d
}

func newDirections(t testing.TB) (*direction, *direction) {
	t.Helper()
	var key [32]byte
	rand.Read(key[:])
	return testDirection(t, exampleID, c2s, key[:]), testDirection(t, exampleID, c2s, key[:])
}

func TestSignedApplicationRecord(t *testing.T) {
	a := require.New(t)
	key := freshKey(t)
	send, recv := newDirections(t)
	ids := make(map[string]bool)
	for i, evidence := range []bool{false, true} {
		data := []byte("a chat message")
		plain, err := send.prepare(key, chat, data, time.Unix(0, 0))
		a.NoError(err)
		wire, err := send.seal(plain)
		a.NoError(err)
		a.Len(wire, len(plain)+16)
		a.LessOrEqual(len(wire), maxRecord)
		// The same input must pass the same checks and charge the
		// same counters regardless of the requested evidence.
		other := *recv
		r, err := recv.open(key.Identity(), wire, evidence)
		a.NoError(err)
		alternate, err := other.open(key.Identity(), wire, !evidence)
		a.NoError(err)
		a.Equal(!evidence, alternate.signed != nil)
		a.Equal(r.metadata, alternate.metadata)
		a.Equal(r.data, alternate.data)
		a.Equal(recv.count, other.count)
		a.Equal(recv.used, other.used)
		a.EqualValues(i+1, r.metadata.Sequence)
		a.False(ids[r.metadata.ID])
		ids[r.metadata.ID] = true
		a.Equal(data, r.data)
		a.Equal(send.count, recv.count)
		a.Equal(send.used, recv.used)
		if !evidence {
			a.Nil(r.signed)
			continue
		}
		clear(wire)
		clear(r.data)
		s := r.signed
		a.NotNil(s)
		body, err := parseEnvelope(plain)
		a.NoError(err)
		a.Equal(body.Metadata, s.Metadata)
		a.Equal(body.Data, s.Data)
		a.Equal(body.Signature, s.Signature)
		a.Equal(key.Identity(), s.Signer)
		pin, err := s.Signer.MarshalBinary()
		a.NoError(err)
		message := binary.AppendUvarint(bytes.Clone(s.Context), uint64(len(s.Metadata)))
		message = append(message, s.Metadata...)
		message = append(message, s.Data...)
		a.True(ed25519.Verify(pin[2:34], message, s.Signature))
		a.NoError(peercred.VerifyFrame(s.Signer, s.Metadata, s.Data, s.Signature))
	}
}

func TestEncryptedMetadataVectors(t *testing.T) {
	key := freshKey(t)
	for _, tc := range components(t, "metadata.", 5) {
		t.Run(tc.ID, func(t *testing.T) {
			a := require.New(t)
			meta, want := metadataCase(t, tc)
			send, recv := newDirections(t)
			plain, err := envelope(key, meta, []byte("test"))
			a.NoError(err)
			wire, err := send.seal(plain)
			a.NoError(err)
			got, err := recv.open(key.Identity(), wire, true)
			a.ErrorIs(err, want)
			if want == nil {
				a.EqualValues(1, recv.count)
				a.Equal(meta, got.signed.Metadata)
			} else {
				a.Zero(recv.count)
				a.Zero(recv.used)
				a.Zero(got)
			}
		})
	}
}

func TestDirectionalBinding(t *testing.T) {
	a := require.New(t)
	key := freshKey(t)
	var raw, fresh [32]byte
	rand.Read(raw[:])
	rand.Read(fresh[:])
	send := testDirection(t, exampleID, c2s, raw[:])
	plain, err := send.prepare(key, chat, nil, time.Unix(0, 0))
	a.NoError(err)
	wire, err := send.seal(plain)
	a.NoError(err)
	for _, d := range []*direction{
		testDirection(t, "ABCDEFGHIJKLMNOPQRSTUVWX", c2s, raw[:]),
		testDirection(t, exampleID, s2c, raw[:]),
		testDirection(t, exampleID, c2s, fresh[:]),
	} {
		got, err := d.open(key.Identity(), wire, true)
		a.ErrorIs(err, ErrRecordAuth)
		a.Zero(got)
		a.Zero(d.count)
		a.Zero(d.used)
	}
	receiver := testDirection(t, exampleID, c2s, raw[:])
	_, err = receiver.open(key.Identity(), wire, false)
	a.NoError(err)
	_, err = receiver.open(key.Identity(), wire, false)
	a.ErrorIs(err, ErrRecordAuth)
	a.EqualValues(1, receiver.count)
	gap := testDirection(t, exampleID, c2s, raw[:])
	next, err := send.prepare(key, chat, nil, time.Unix(0, 0))
	a.NoError(err)
	second, err := send.seal(next)
	a.NoError(err)
	_, err = gap.open(key.Identity(), second, false)
	a.ErrorIs(err, ErrRecordAuth)
	a.Zero(gap.count)
	a.Zero(gap.used)
}

func TestRecordInnerFailures(t *testing.T) {
	key := freshKey(t)
	for _, tc := range []struct {
		name  string
		route pb.Route
		seq   uint64
		want  error
	}{
		{"sequence", chat, 2, ErrSequence},
		{"signature", chat, 1, peercred.ErrFrameSignature},
		{"wrong-key", chat, 1, peercred.ErrFrameSignature},
		{"tag", chat, 1, ErrRecordAuth},
		{"ping", ping, 1, ErrControl},
		{"pong", pong, 1, ErrControl},
		{"close", closeChat, 1, ErrControl},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			meta, err := encodeMetadata([16]byte{1}, time.Unix(0, 0), tc.seq, tc.route)
			a.NoError(err)
			sign := key
			if tc.name == "wrong-key" {
				sign = freshKey(t)
			}
			plain, err := envelope(sign, meta, []byte{1})
			a.NoError(err)
			if tc.name == "signature" {
				body, err := parseEnvelope(plain)
				a.NoError(err)
				body.Signature[0] ^= 1
			}
			send, recv := newDirections(t)
			wire, err := send.seal(plain)
			a.NoError(err)
			if tc.name == "tag" {
				wire[len(wire)-1] ^= 1
			}
			got, err := recv.open(key.Identity(), wire, true)
			a.ErrorIs(err, tc.want)
			a.Zero(got)
			a.Zero(recv.count)
			a.Zero(recv.used)
		})
	}
}

// Keep the outer AEAD valid except in the explicit tag case. Changing
// the evidence preference must never change what the receiver accepts.
func TestSignedRoutes(t *testing.T) {
	a := require.New(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	a.NoError(err)
	key, err := peercred.FromSeeds(private.Seed(), bytes.Repeat([]byte{1}, 32))
	a.NoError(err)
	defer key.Close()
	other := freshKey(t)
	for _, route := range []pb.Route{chat, closeChat, ping, pong, sessionData, capabilities, pairing} {
		t.Run(route.String(), func(t *testing.T) {
			a := require.New(t)
			meta, err := encodeMetadata([16]byte{1}, time.Unix(1, 0), 1, route)
			a.NoError(err)
			changed, err := encodeMetadata([16]byte{2}, time.Unix(1, 0), 1, route)
			a.NoError(err)
			var data []byte
			if route != closeChat {
				data = []byte("12345678")
			}
			signature, err := key.SignFrame(meta, data)
			a.NoError(err)
			a.Equal(ed25519.Sign(private, signBytes(meta, data)), signature)
			foreign, err := other.SignFrame(meta, data)
			a.NoError(err)
			wrong := signBytes(meta, data)
			wrong[1] ^= 1
			bad := peercred.ErrFrameSignature
			for _, tc := range []struct {
				name            string
				meta, data, sig []byte
				want            error
			}{
				{"accepted", meta, data, signature, nil},
				{"missing", meta, data, nil, ErrEnvelope},
				{"short", meta, data, signature[:63], ErrEnvelope},
				{"key", meta, data, foreign, bad},
				{"context", meta, data, ed25519.Sign(private, wrong), bad},
				{"metadata", changed, data, signature, bad},
				{"payload", meta, append(bytes.Clone(data), 0), signature, bad},
				{"tag", meta, data, signature, ErrRecordAuth},
			} {
				t.Run(tc.name, func(t *testing.T) {
					a := require.New(t)
					plain, err := marshalPadded(&pb.SignedTransport{
						Metadata: tc.meta, Data: tc.data, Signature: tc.sig,
					}, 0)
					a.NoError(err)
					send, initial := newDirections(t)
					wire, err := send.seal(plain)
					a.NoError(err)
					if tc.want == ErrRecordAuth {
						wire[len(wire)-1] ^= 1
					}
					for _, evidence := range []bool{false, true} {
						recv := *initial
						got, err := recv.open(key.Identity(), wire, evidence)
						a.ErrorIs(err, tc.want)
						if err != nil {
							a.Zero(got)
							a.Zero(recv.count)
							a.Zero(recv.used)
							continue
						}
						a.Equal(route, got.metadata.Route)
						a.Equal(data, got.data)
						a.Equal(send.count, recv.count)
						a.Equal(send.used, recv.used)
						if !evidence || route != chat {
							a.Nil(got.signed)
							continue
						}
						s := got.signed
						a.NotNil(s)
						a.Equal(meta, s.Metadata)
						a.Equal(data, s.Data)
						a.Equal(signature, s.Signature)
						a.NoError(peercred.VerifyFrame(s.Signer, s.Metadata, s.Data, s.Signature))
					}
				})
			}
		})
	}
}

func TestRecordLimits(t *testing.T) {
	a := require.New(t)
	key := freshKey(t)
	for _, size := range buckets {
		d, _ := newDirections(t)
		d.used = maxBytes - uint64(size)
		d.count = maxRecords - 1
		n, err := d.next(size)
		a.NoError(err)
		a.EqualValues(maxRecords, n)
		d.used++
		_, err = d.next(size)
		a.ErrorIs(err, ErrRecordLimit)
		d.used = 0
		d.count++
		_, err = d.next(size)
		a.ErrorIs(err, ErrRecordLimit)
		d.count = math.MaxUint64
		_, err = d.next(size)
		a.ErrorIs(err, ErrRecordLimit)
	}
	send, recv := newDirections(t)
	send.count = maxRecords - 1
	recv.count = send.count
	plain, err := send.prepare(key, capabilities, []byte("rejected by later operation"), time.Now())
	a.NoError(err)
	send.used = maxBytes - uint64(len(plain))
	recv.used = send.used
	wire, err := send.seal(plain)
	a.NoError(err)
	got, err := recv.open(key.Identity(), wire, true)
	a.NoError(err)
	a.Nil(got.signed)
	a.EqualValues(maxRecords, recv.count)
	a.EqualValues(maxBytes, recv.used)
	_, err = send.seal(plain)
	a.ErrorIs(err, ErrRecordLimit)
	_, err = recv.open(key.Identity(), wire, false)
	a.ErrorIs(err, ErrRecordLimit)
}

func TestPreSealFailure(t *testing.T) {
	a := require.New(t)
	key := freshKey(t)
	send, recv := newDirections(t)
	for _, tc := range []struct {
		route pb.Route
		data  []byte
		want  error
	}{
		{chat, make([]byte, maxPlaintext), ErrTooLarge},
		{ping, nil, ErrControl}, {closeChat, []byte{1}, ErrControl},
		{pb.Route(12), nil, ErrRoute},
	} {
		_, err := send.prepare(key, tc.route, tc.data, time.Now())
		a.ErrorIs(err, tc.want)
	}
	func() {
		old := rand.Reader
		defer func() { rand.Reader = old }()
		rand.Reader = iotest.ErrReader(io.ErrUnexpectedEOF)
		_, err := send.prepare(key, chat, nil, time.Now())
		a.ErrorIs(err, io.ErrUnexpectedEOF)
	}()
	a.Zero(send.count)
	a.Zero(send.used)
	plain, err := send.prepare(key, chat, nil, time.Now())
	a.NoError(err)
	wire, err := send.seal(plain)
	a.NoError(err)
	got, err := recv.open(key.Identity(), wire, false)
	a.NoError(err)
	a.EqualValues(1, got.metadata.Sequence)
}
