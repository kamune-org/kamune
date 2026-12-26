package peer

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/domain"
)

// RFC006 §9. Only an explicit invocation can create a new fixture.
// Never overwrite a recorded exchange or inject keys into live code.
var generate = flag.String("write-v3-vectors", "", "create missing peer fixture by group")

const (
	vectorDir    = "../../docs/rfc/testdata/v3/"
	vectorFormat = "kamune-vectors/1"
)

type vectors[T any] struct {
	Format string `json:"format"`
	Cases  []T    `json:"cases"`
}

func readVectors[T any](t testing.TB, group string, makeCases func() []T) []T {
	t.Helper()
	a := require.New(t)
	name := vectorDir + "peer-" + group + ".json"
	if makeCases != nil && *generate == group {
		file := vectors[T]{vectorFormat, makeCases()}
		raw, err := json.Marshal(file, json.Deterministic(true), jsontext.WithIndent("  "))
		a.NoError(err)
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		a.NoError(err)
		_, err = f.Write(append(raw, '\n'))
		a.NoError(f.Close())
		a.NoError(err)
	}
	raw, err := os.ReadFile(name)
	a.NoError(err)
	var file vectors[T]
	a.NoError(json.Unmarshal(raw, &file, json.RejectUnknownMembers(true)))
	a.Equal(vectorFormat, file.Format)
	return file.Cases
}

type outcomeCase struct {
	id  string
	req request
	d   decision
}

func outcomeCases() []outcomeCase {
	const prior = "ABCDEFGHIJKLMNOPQRSTUVWX"
	g, other := generation{1}, generation{2}
	ordinary := request{mode: wantNew}
	either := request{mode: continueOrNew, id: prior, generation: g}
	only := request{mode: continueOnly, id: prior, generation: g, display: display{"Sam", "2.0"}}
	fallback := request{mode: wantFallback, id: prior, generation: g}
	recoverPair := request{mode: wantRecovery, generation: g}
	return []outcomeCase{
		{"peer.new-zero-tag", ordinary, decision{outcome: newSession, display: display{"Robin", "1.0"}}},
		{"peer.continue", either, decision{outcome: continued, generation: g}},
		{"peer.continue-only", only, decision{outcome: continued, generation: g, display: display{"Robin", "3.0"}}},
		{"peer.fallback-listener", either, decision{outcome: newSession, generation: g}},
		{"peer.fallback-dialer", fallback, decision{outcome: newSession, generation: g}},
		{"peer.recovery", recoverPair, decision{outcome: recovery, generation: other}},
		{"peer.busy", only, decision{outcome: busy, generation: g}},
		{"peer.stop-generic", only, decision{outcome: stop, reason: genericRejection}},
		{"peer.stop-mismatch", request{mode: wantNew, generation: g}, decision{outcome: stop, reason: pairingMismatch, generation: other}},
		{"peer.stop-unavailable", only, decision{outcome: stop, reason: continuationUnavailable, generation: g}},
		{"peer.stop-recovery", recoverPair, decision{outcome: stop, reason: recoveryDeclined}},
		{"peer.stop-policy", ordinary, decision{outcome: stop, reason: policyRefusal}},
	}
}

func TestOutcomeVectors(t *testing.T) {
	a := require.New(t)
	cases := outcomeCases()
	frozen := readVectors(t, "outcomes", func() []recording {
		var list []recording
		for _, tc := range cases {
			list = append(list, captureOutcome(t, tc))
		}
		return list
	})
	a.Len(frozen, len(cases))
	for i, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			a := require.New(t)
			v := frozen[i]
			a.Equal(tc.id, v.ID)
			a.Len(v.Input, 10)
			if i == 0 {
				a.Zero([32]byte(v.input(t, "client_hello")[34:66]))
			}
			req, err := tc.req.encode()
			a.NoError(err)
			a.Equal(fromHex(t, v.Expected.Request), req)
			d, err := tc.d.encode()
			a.NoError(err)
			a.Equal(fromHex(t, v.Expected.Decision), d)
			v.checkHello(t)
			h := v.replayAs(t, confirm, tc.req, tc.d)
			if tc.d.outcome == busy || tc.d.outcome == stop {
				keys, err := h.derive()
				a.ErrorIs(err, ErrOutcome)
				a.Nil(keys)
				a.Empty(v.Expected.ID)
				a.Empty(v.Expected.C2S)
				a.Empty(v.Expected.S2C)
				a.Empty(v.Expected.Traffic)
				a.Empty(v.Expected.Exporter)
				return
			}
			if tc.d.outcome == continued {
				a.Equal(string(tc.req.id), v.Expected.ID)
			} else {
				a.NotEqual(string(tc.req.id), v.Expected.ID)
			}
			v.checkKeys(t, h)
		})
	}
}

func captureOutcome(t testing.TB, tc outcomeCase) recording {
	t.Helper()
	return captureOrdered(t, tc, 0)
}

func captureOrdered(t testing.TB, tc outcomeCase, initiator pairPosition) recording {
	t.Helper()
	a := require.New(t)
	v := recording{ID: tc.id, Input: make(map[string]string)}
	save := func(name string, raw []byte) { v.Input[name+"_hex"] = hex.EncodeToString(raw) }
	for _, who := range []string{"initiator", "responder"} {
		for _, alg := range []string{"ed25519", "mldsa65"} {
			var seed [32]byte
			rand.Read(seed[:])
			save(who+"_"+alg+"_seed", seed[:])
		}
	}
	// Select roles before constructing any handshake bytes. Never
	// rearrange identities in an existing transcript.
	if initiator != 0 {
		order, err := pairOrder(v.key(t, "initiator").Identity(), v.key(t, "responder").Identity())
		a.NoError(err)
		if order != initiator {
			for _, suffix := range []string{"_ed25519_seed_hex", "_mldsa65_seed_hex"} {
				l, r := "initiator"+suffix, "responder"+suffix
				v.Input[l], v.Input[r] = v.Input[r], v.Input[l]
			}
		}
	}
	c, first, err := startHello()
	a.NoError(err)
	defer c.discard()
	if tc.id == "peer.new-zero-tag" {
		clear(c.wire[34:66])
		clear(first[34:66])
	}
	sk, err := c.key.Bytes()
	a.NoError(err)
	save("xwing_private", sk)
	save("client_hello", first)
	parsed, err := parseHello(first)
	a.NoError(err)
	server, second, err := parsed.respond()
	a.NoError(err)
	defer server.discard()
	save("server_hello", second)
	recipient, err := hpke.NewRecipient(second[34:], c.key, hpke.HKDFSHA512(), hpke.ExportOnly(), domain.PeerKEXInfo.Prefix())
	a.NoError(err)
	ss, err := recipient.Export(string(domain.PeerKEXExport.Prefix()), 64)
	a.NoError(err)
	v.Expected.SS = hex.EncodeToString(ss)
	client, err := c.complete(second)
	a.NoError(err)
	defer client.discard()
	v.Expected.HS = hex.EncodeToString(client.secret)
	hello := client.digest()
	v.Expected.Hello = hex.EncodeToString(hello[:])

	resp, err := server.seal(responderAuth, v.key(t, "responder"), request{}, decision{})
	a.NoError(err)
	save("responder_wire", resp)
	v.Expected.Responder = captureFrame(t, client, resp)
	init, err := client.seal(initiatorAuth, v.key(t, "initiator"), tc.req, decision{})
	a.NoError(err)
	save("initiator_wire", init)
	v.Expected.Initiator = captureFrame(t, server, init)
	fields, err := tc.req.encode()
	a.NoError(err)
	v.Expected.Request = hex.EncodeToString(fields)
	var reply bytes.Buffer
	err = server.reply(tc.d, func(sessionID) error { return nil }, reply.Write)
	a.NoError(err)
	save("confirm_wire", reply.Bytes())
	v.Expected.Confirm = captureFrame(t, client, reply.Bytes())
	fields, err = tc.d.encode()
	a.NoError(err)
	v.Expected.Decision = hex.EncodeToString(fields)
	a.Equal(client.digest(), server.digest())

	if tc.d.outcome == busy || tc.d.outcome == stop {
		return v
	}
	final := client.digest()
	traffic, err := expand(client.secret, domain.PeerTrafficSecret.Prefix(), final[:], 64)
	a.NoError(err)
	v.Expected.Traffic = hex.EncodeToString(traffic)
	left, err := client.derive()
	a.NoError(err)
	defer left.discard()
	right, err := server.derive()
	a.NoError(err)
	defer right.discard()
	a.Equal(left, right)
	v.Expected.ID = string(left.id)
	v.Expected.C2S = hex.EncodeToString(left.c2s)
	v.Expected.S2C = hex.EncodeToString(left.s2c)
	v.Expected.Exporter = hex.EncodeToString(left.exporter)
	return v
}

func captureFrame(t testing.TB, h *handshake, wire []byte) checkpoint {
	t.Helper()
	a := require.New(t)
	l, err := frameLayout(h.next)
	a.NoError(err)
	header := wire[:headerSize]
	key, ad, err := h.protection(l, header)
	a.NoError(err)
	cp := checkpoint{Key: hex.EncodeToString(key), AD: hex.EncodeToString(ad)}
	cipher, err := chacha20poly1305.NewX(key)
	a.NoError(err)
	body, err := cipher.Open(nil, header[2:], wire[headerSize:], ad)
	a.NoError(err)
	if h.next != confirm {
		sig, err := h.checkpoint(header, body[:l.fieldEnd])
		a.NoError(err)
		cp.Signature = hex.EncodeToString(sig[:])
	}
	fin, err := h.checkpoint(header, body[:l.finishAt])
	a.NoError(err)
	cp.Finished = hex.EncodeToString(fin[:])
	_, err = h.open(h.next, wire)
	a.NoError(err)
	sum := h.digest()
	cp.Event = hex.EncodeToString(sum[:])
	return cp
}
