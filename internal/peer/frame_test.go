package peer

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

func freshKey(t testing.TB) peercred.Key {
	t.Helper()
	a := require.New(t)
	key, err := peercred.Generate()
	a.NoError(err)
	t.Cleanup(key.Close)
	return key
}

// Drive the isolated frame layer with already selected test identities.
// Policy, pin commits and session attachment are outside this helper.
func liveFrames(t testing.TB, r request, d decision, zeroTag bool) (*handshake, *handshake, [][]byte) {
	t.Helper()
	return liveFramesWithKeys(t, freshKey(t), freshKey(t), r, d, zeroTag)
}

func liveFramesWithKeys(t testing.TB, alice, bob peercred.Key, r request, d decision, zeroTag bool) (*handshake, *handshake, [][]byte) {
	t.Helper()
	a := require.New(t)
	c, s, first, second := liveHello(t, zeroTag)
	a.NotEqual(alice.Identity(), bob.Identity())
	resp, err := s.seal(responderAuth, bob, request{}, decision{})
	a.NoError(err)
	a.Len(resp, 5465)
	got, err := c.open(responderAuth, resp)
	a.NoError(err)
	a.Equal(received{identity: bob.Identity()}, got)
	a.Equal(s.digest(), c.digest())

	init, err := c.seal(initiatorAuth, alice, r, decision{})
	a.NoError(err)
	a.Len(init, 5620)
	got, err = s.open(initiatorAuth, init)
	a.NoError(err)
	a.Equal(received{identity: alice.Identity(), request: r}, got)
	a.Equal(s.digest(), c.digest())

	var reserved sessionID
	var reply []byte
	err = s.reply(d, func(id sessionID) error {
		reserved = id
		return nil
	}, func(wire []byte) (int, error) {
		reply = bytes.Clone(wire)
		return len(wire), nil
	})
	a.NoError(err)
	a.Equal(r.permitsSuccess(d), reserved.valid())
	a.Len(reply, 238)
	got, err = c.open(confirm, reply)
	a.NoError(err)
	a.Equal(received{decision: d}, got)
	a.Equal(s.digest(), c.digest())
	a.Equal(6619, len(second)+len(resp))
	a.Equal(13759, len(first)+len(second)+len(resp)+len(init)+len(reply))
	return c, s, [][]byte{first, second, resp, init, reply}
}

func TestLiveFrames(t *testing.T) {
	a := require.New(t)
	g := generation{9}
	long := display{strings.Repeat("é", 32), strings.Repeat("v", 31) + "\x00"}
	for _, tc := range []struct {
		r request
		d decision
	}{
		{request{mode: wantNew}, decision{outcome: newSession}},
		{request{mode: wantRecovery}, decision{outcome: recovery, generation: g, display: long}},
		{request{mode: continueOrNew, generation: g, id: exampleID, display: long}, decision{outcome: newSession, generation: g}},
		{request{mode: continueOnly, generation: g, id: exampleID}, decision{outcome: continued, generation: g}},
		{request{mode: wantFallback, generation: g, id: exampleID}, decision{outcome: busy, generation: g}},
		{request{mode: wantNew}, decision{outcome: stop, reason: genericRejection}},
		{request{mode: wantNew}, decision{outcome: stop, generation: g, reason: pairingMismatch}},
	} {
		c, s, w := liveFrames(t, tc.r, tc.d, false)
		other, _, w2 := liveFrames(t, tc.r, tc.d, true)
		a.NotEqual(c.digest(), other.digest())
		a.NotEqual(s.secret, other.secret)
		for i := 2; i < 5; i++ {
			a.Equal([]byte{3, byte(i + 1)}, w[i][:2])
			a.NotEqual(w[i][2:26], w2[i][2:26])
		}
		a.NotEqual(w[2][2:26], w[4][2:26])
	}
}

func beforeFrame(t testing.TB, v recording, kind byte) *handshake {
	t.Helper()
	h := v.replay(t, kind-1)
	h.side = dialer
	if kind == initiatorAuth {
		h.side = listener
	}
	return h
}

func assertRejected(t *testing.T, h *handshake, kind byte, wire []byte, want error) {
	t.Helper()
	a := require.New(t)
	got, err := h.open(kind, wire)
	a.ErrorIs(err, want)
	a.Zero(got)
	a.Nil(h.secret)
	a.Nil(h.events)
	_, err = h.open(kind, wire)
	a.ErrorIs(err, ErrState)
}

func TestRejectEncryptedFrames(t *testing.T) {
	v := recorded(t)
	for _, tc := range []struct {
		kind byte
		name string
	}{
		{responderAuth, "responder"}, {initiatorAuth, "initiator"}, {confirm, "confirm"},
	} {
		raw := v.input(t, tc.name+"_wire")
		for _, test := range []struct {
			name  string
			index int
			want  error
		}{
			{"short", -1, ErrFrame}, {"long", -2, ErrFrame},
			{"version", 0, ErrFrame}, {"type", 1, ErrFrame},
			{"nonce", 2, ErrAuthentication}, {"ciphertext", 26, ErrAuthentication},
			{"tag", len(raw) - 1, ErrAuthentication},
		} {
			t.Run(tc.name+"/"+test.name, func(t *testing.T) {
				h := beforeFrame(t, v, tc.kind)
				wire := bytes.Clone(raw)
				switch test.index {
				case -1:
					wire = wire[:len(raw)-1]
				case -2:
					wire = append(wire, 0)
				default:
					wire[test.index] ^= 1
				}
				assertRejected(t, h, tc.kind, wire, test.want)
			})
		}
	}
}

// Recompute every enclosing check after changing only the indicated
// field. Even an authenticated sender must obey the plaintext layout.
func TestRejectAuthenticatedPlaintext(t *testing.T) {
	v := recorded(t)
	for _, tc := range []struct {
		name, part string
		kind       byte
		offset     int
		want       error
	}{
		{"responder", "identity", 3, 1, attest.ErrInvalidIdentity},
		{"responder", "ed", 3, 1986, peercred.ErrProof},
		{"responder", "ml", 3, 2050, peercred.ErrProof},
		{"responder", "finished", 3, 5359, ErrFinished},
		{"initiator", "name padding", 4, 2050, ErrFrame},
		{"initiator", "version padding", 4, 2083, ErrFrame},
		{"initiator", "mode", 4, 2084, ErrFrame},
		{"initiator", "id", 4, 2085, ErrFrame},
		{"initiator", "signed name", 4, 1987, peercred.ErrProof},
		{"initiator", "signed release", 4, 2052, peercred.ErrProof},
		{"initiator", "signed generation", 4, 2109, peercred.ErrProof},
		{"initiator", "ed", 4, 2141, peercred.ErrProof},
		{"initiator", "ml", 4, 2205, peercred.ErrProof},
		{"initiator", "finished", 4, 5514, ErrFinished},
		{"confirm", "outcome", 5, 0, ErrFrame},
		{"confirm", "reason", 5, 1, ErrFrame},
		{"confirm", "padding", 5, 66, ErrFrame},
		{"confirm", "finished", 5, 132, ErrFinished},
	} {
		t.Run(tc.name+"/"+tc.part, func(t *testing.T) {
			a := require.New(t)
			h := beforeFrame(t, v, tc.kind)
			wire := v.input(t, tc.name+"_wire")
			header := wire[:26]
			l, err := frameLayout(tc.kind)
			a.NoError(err)
			key, ad, err := h.protection(l, header)
			a.NoError(err)
			cipher, err := chacha20poly1305.NewX(key)
			a.NoError(err)
			body, err := cipher.Open(nil, header[2:], wire[26:], ad)
			a.NoError(err)
			body[tc.offset] ^= 1
			if tc.kind == initiatorAuth && errors.Is(tc.want, ErrFrame) {
				key := v.key(t, "initiator")
				checkpoint, err := h.checkpoint(header, body[:l.fieldEnd])
				a.NoError(err)
				proof, err := key.SignInitiator(checkpoint)
				a.NoError(err)
				copy(body[l.fieldEnd:], proof)
			}
			if tc.offset < l.finishAt {
				mac, err := h.finished(l, header, body[:l.finishAt])
				a.NoError(err)
				copy(body[l.finishAt:], mac)
			}
			bad := cipher.Seal(bytes.Clone(header), header[2:], body, ad)
			assertRejected(t, h, tc.kind, bad, tc.want)
		})
	}
}

func TestHandshakeOrderAndRandomness(t *testing.T) {
	v := recorded(t)
	a := require.New(t)
	for _, kind := range []byte{responderAuth, initiatorAuth, confirm} {
		h := beforeFrame(t, v, kind)
		assertRejected(t, h, kind+1, nil, ErrState)
		h = beforeFrame(t, v, kind)
		wire, err := h.seal(kind, peercred.Key{}, request{}, decision{})
		a.ErrorIs(err, ErrState)
		a.Nil(wire)
		a.Nil(h.secret)
		h = beforeFrame(t, v, kind)
		if h.side == dialer {
			h.side = listener
		} else {
			h.side = dialer
		}
		func() {
			old := rand.Reader
			defer func() { rand.Reader = old }()
			rand.Reader = iotest.ErrReader(io.ErrUnexpectedEOF)
			wire, err = h.seal(kind, peercred.Key{}, request{}, decision{})
		}()
		a.ErrorIs(err, io.ErrUnexpectedEOF)
		a.Nil(wire)
		a.Nil(h.secret)
	}
}

func TestHelloBinding(t *testing.T) {
	a := require.New(t)
	v := recorded(t)
	for _, i := range []int{2, 34, 65} {
		c := v.hello(t)
		c.wire[i] ^= 1
		h, err := c.complete(v.input(t, "server_hello"))
		a.NoError(err)
		assertRejected(t, h, responderAuth, v.input(t, "responder_wire"), ErrAuthentication)
	}
	for _, i := range []int{2, 34} {
		wire := v.input(t, "server_hello")
		wire[i] ^= 1
		h, err := v.hello(t).complete(wire)
		if err != nil {
			a.ErrorIs(err, ErrExchange)
			a.Nil(h)
		} else {
			assertRejected(t, h, responderAuth, v.input(t, "responder_wire"), ErrAuthentication)
		}
	}
}

func TestRefusalRequiresFinished(t *testing.T) {
	a := require.New(t)
	v := recorded(t)
	for _, d := range []decision{
		{outcome: busy}, {outcome: stop, reason: genericRejection},
		{outcome: stop, reason: pairingMismatch, generation: generation{1}},
	} {
		h := beforeFrame(t, v, confirm)
		header := v.input(t, "confirm_wire")[:26]
		l, err := frameLayout(confirm)
		a.NoError(err)
		key, ad, err := h.protection(l, header)
		a.NoError(err)
		cipher, err := chacha20poly1305.NewX(key)
		a.NoError(err)
		body, err := d.encode()
		a.NoError(err)
		body = append(body, make([]byte, 64)...)
		wire := cipher.Seal(bytes.Clone(header), header[2:], body, ad)
		assertRejected(t, h, confirm, wire, ErrFinished)
	}
}

func TestFailedSealEndsAttempt(t *testing.T) {
	a := require.New(t)
	v := recorded(t)
	key := v.key(t, "initiator")
	h := v.replay(t, responderAuth)
	out, err := h.seal(initiatorAuth, key, request{}, decision{})
	a.ErrorIs(err, ErrFrame)
	a.Nil(out)
	a.Nil(h.events)
	h = v.replay(t, responderAuth)
	key.Close()
	out, err = h.seal(initiatorAuth, key, request{mode: wantNew}, decision{})
	a.ErrorIs(err, peercred.ErrClosed)
	a.Nil(out)
	a.Nil(h.secret)
}
