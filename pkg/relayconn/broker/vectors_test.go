package broker

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
)

const (
	vectorDir    = "../../../docs/rfc/testdata/v3/"
	vectorFormat = "kamune-vectors/1"
)

var write = flag.String("write-v3-vectors", "", "create a missing broker fixture by group")

type vectors[T any] struct {
	Format string `json:"format"`
	Cases  []T    `json:"cases"`
}

func load[T any](t testing.TB, group string, capture func() []T) []T {
	t.Helper()
	a := require.New(t)
	file := vectorDir + "broker-" + group + ".json"
	// Only an explicitly requested, missing group can be created.
	if capture != nil && *write == "broker-"+group {
		data := vectors[T]{vectorFormat, capture()}
		b, err := json.Marshal(data, json.Deterministic(true), jsontext.WithIndent("  "))
		a.NoError(err)
		f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0644)
		a.NoError(err)
		_, err = f.Write(append(b, '\n'))
		a.NoError(f.Close())
		a.NoError(err)
	}
	b, err := os.ReadFile(file)
	a.NoError(err)
	var data vectors[T]
	a.NoError(json.Unmarshal(b, &data, json.RejectUnknownMembers(true)))
	a.Equal(vectorFormat, data.Format)
	return data.Cases
}

func decodeHex(t testing.TB, s string) []byte {
	t.Helper()
	a := require.New(t)
	raw, err := hex.DecodeString(s)
	a.NoError(err)
	a.Equal(s, hex.EncodeToString(raw))
	return raw
}

type rejection struct {
	Packet string `json:"packet"`
	Offset int    `json:"offset"`
	Xor    byte   `json:"xor"`
	Reason string `json:"reason"`
	Retire bool   `json:"retire"`
}

type setupVector struct {
	ID    string `json:"id"`
	Input struct {
		Deployment  string    `json:"deployment_source"`
		Observed    string    `json:"observed"`
		Broker      string    `json:"broker"`
		CookieKey   string    `json:"cookie_key_hex"`
		Stamp       int64     `json:"issue_unix_seconds"`
		Attempt     string    `json:"attempt_hex"`
		Private     string    `json:"xwing_private_hex"`
		ClientNonce string    `json:"client_nonce_hex"`
		ServerNonce string    `json:"server_nonce_hex"`
		Response    string    `json:"xwing_response_hex"`
		Proof       string    `json:"deployment_proof_hex"`
		Channel     string    `json:"channel_hex"`
		Limits      [4]uint64 `json:"limits"`
	} `json:"input"`
	Expected map[string]string `json:"expected"`
	Reject   []rejection       `json:"reject"`
}

func logical(flight [][]byte, offset int) []byte {
	var out []byte
	for _, raw := range flight {
		out = append(out, raw[offset:]...)
	}
	return out
}

func captureSetup(t testing.TB) setupVector {
	t.Helper()
	return freezeSetup(t, newSetup(t), "broker.setup")
}

func freezeSetup(t testing.TB, x *setupFixture, name string) setupVector {
	t.Helper()
	a := require.New(t)
	sk, err := x.c.state.clientKey.Bytes()
	a.NoError(err)
	defer clear(sk)
	x.s.state.limits = channelLimits{3599, 119, 1000000, 1000000000}
	x.complete(t)
	c, s := logical(x.client, 128), logical(x.server, 26)
	v := setupVector{ID: name, Expected: map[string]string{}, Reject: rejectSetup()}
	in := &v.Input
	in.Deployment = "core.identity"
	in.Observed = x.c.state.route.local.String()
	in.Broker = serverAddr.String()
	in.Stamp = x.now.Now().Unix()
	in.CookieKey = hex.EncodeToString(x.cookies.keys[in.Stamp/60%2].secret[:])
	in.Attempt = hex.EncodeToString(x.p[6:22])
	in.Private = hex.EncodeToString(sk)
	in.ClientNonce = hex.EncodeToString(c[17:49])
	in.ServerNonce = hex.EncodeToString(s[17:49])
	in.Response = hex.EncodeToString(s[49:1169])
	in.Proof = hex.EncodeToString(s[3155:6528])
	in.Channel = hex.EncodeToString(x.ready[22:38])
	l := x.s.state.limits
	in.Limits = [4]uint64{l.age, l.idle, l.records, l.bytes}
	v.replay(t, true)
	for name, raw := range map[string][]byte{
		"probe": x.p, "cookie": x.b, "client_hello": c, "broker_hello": s,
		"confirmation": x.f, "ready": x.ready,
	} {
		a.Equal(hex.EncodeToString(raw), v.Expected[name+"_hex"], name)
	}
	for name, flight := range map[string][][]byte{"client": x.client, "broker": x.server} {
		for i, p := range flight {
			a.Equal(hex.EncodeToString(p), v.Expected[fmt.Sprintf("%s_fragment_%d_hex", name, i)])
		}
	}
	return v
}

// Only tests reconstruct a synthetic local input and prior approval.
// An independent Go broker can answer the recorded client flight with
// new randomness. The recorded response and signatures are inputs to
// the opposite replay direction.
func (v setupVector) start(t testing.TB) *setupFixture {
	t.Helper()
	a := require.New(t)
	in := v.Input
	a.Equal("core.identity", in.Deployment)
	client, service := clientRoute, serverRoute
	if v.ID == "broker.setup.dialer" {
		client = dialRoute()
		service.remote = client.local
	}
	a.Equal(client.local, netip.MustParseAddrPort(in.Observed))
	a.Equal(serverAddr, netip.MustParseAddrPort(in.Broker))
	now := &testClock{now: time.Unix(in.Stamp, 0).UTC()}
	d := testDeployment(t)
	r := &cookieKeys{clock: now}
	epoch := in.Stamp / 60
	key := decodeHex(t, in.CookieKey)
	a.Len(key, 32)
	r.keys[epoch%2] = cookieKey{secret: [32]byte(key), born: now.Now(), epoch: epoch}
	c, err := reserve(now, client).reserve()
	a.NoError(err)
	c.approval = setupApproval{route: client, pin: d.Identity()}
	attempt := decodeHex(t, in.Attempt)
	a.Len(attempt, 16)
	c.id = wireID(attempt)
	c.clientKey, err = hpke.MLKEM768X25519().NewPrivateKey(decodeHex(t, in.Private))
	a.NoError(err)
	a.EqualValues(0x647a, c.clientKey.KEM().ID())
	a.EqualValues(3, hpke.HKDFSHA512().ID())
	a.EqualValues(0xffff, hpke.ExportOnly().ID())
	nonce := decodeHex(t, in.ClientNonce)
	a.Len(nonce, 32)
	c.client = append([]byte{2}, attempt...)
	c.client = append(c.client, nonce...)
	c.client = append(c.client, c.clientKey.PublicKey().Bytes()...)
	a.Len(c.client, 1265)
	p := encodeProbe(c.id, commitment(c.client))
	c.in = assembly{kind: kindServer, id: c.id, source: serverAddr, challenge: setupChallenge{p: p}}
	c.setFlight(kindCookie, [][]byte{p[:]})
	channel := decodeHex(t, in.Channel)
	a.Len(channel, 16)
	sr := reserve(now, service)
	l := in.Limits
	sr.limits = channelLimits{l[0], l[1], l[2], l[3]}
	server, err := await(sr, c.id, wireID(channel), r, d.Broker())
	a.NoError(err)
	x := &setupFixture{now: now, cookies: r, d: d, c: setupAttempt{state: c}, s: server, p: p[:]}
	t.Cleanup(x.close)
	return x
}

func (v setupVector) replay(t testing.TB, capture bool) {
	t.Helper()
	a := require.New(t)
	n := 0
	check := func(label string, b []byte) {
		t.Helper()
		key := label + "_hex"
		n++
		if capture {
			v.Expected[key] = hex.EncodeToString(b)
		} else {
			a.Contains(v.Expected, key)
			a.Equal(v.Expected[key], hex.EncodeToString(b), key)
		}
	}
	x := v.start(t)
	id := x.d.Identity()
	identity, err := id.MarshalBinary()
	a.NoError(err)
	check("identity", identity)
	fp, err := id.DeploymentFingerprint()
	a.NoError(err)
	check("fingerprint", fp[:])
	x.toClientHello(t)
	h := x.c.state.in.challenge
	c := x.c.state.client
	check("client_hello", c)
	check("client_public_key", c[49:])
	check("commitment", h.p[23:])
	check("probe", x.p)
	check("cookie", x.b)
	check("cookie_mac", h.b[36:])
	a.Equal(c, logical(x.client, 128))
	for i, raw := range x.client {
		check(fmt.Sprintf("client_fragment_%d", i), raw)
	}
	s := append([]byte{2}, h.p[6:22]...)
	nonce := decodeHex(t, v.Input.ServerNonce)
	enc := decodeHex(t, v.Input.Response)
	a.Len(nonce, 32)
	a.Len(enc, 1120)
	s = append(s, nonce...)
	s = append(s, enc...)
	s = append(s, identity...)
	a.Len(s, 3155)
	recipient, err := hpke.NewRecipient(enc, x.c.state.clientKey, hpke.HKDFSHA512(),
		hpke.ExportOnly(), domain.BrokerKEXInfo.Prefix())
	a.NoError(err)
	ss, err := recipient.Export(string(domain.BrokerKEXExport.Prefix()), 64)
	a.NoError(err)
	check("ss", ss)
	clear(ss)
	hs, err := extract(recipient)
	a.NoError(err)
	defer clear(hs)
	check("hs", hs)
	proofHash := h.transcript(c, s, nil)
	check("proof_hash", proofHash[:])
	check("sign_input", append(domain.BrokerServerSign.Prefix(), proofHash[:]...))
	proof := decodeHex(t, v.Input.Proof)
	a.Len(proof, 3373)
	a.NoError(peercred.VerifyBroker(id, proofHash, proof))
	a.ErrorIs(peercred.VerifyRelay(id, proofHash, proof), peercred.ErrProof)
	s = append(s, proof...)
	a.Len(s, 6528)
	finishHash := h.transcript(c, s, nil)
	check("server_finished_hash", finishHash[:])
	finished, err := computeFinished(hs, domain.BrokerServerFinished.Prefix(), finishHash)
	a.NoError(err)
	check("server_finished", finished)
	s = append(s, finished...)
	a.Len(s, 6592)
	check("broker_hello", s)
	flight, err := h.fragments(kindServer, s)
	a.NoError(err)
	a.Len(flight, 7)
	for i, raw := range flight {
		check(fmt.Sprintf("broker_fragment_%d", i), raw)
	}
	clientHash := h.transcript(c, s, nil)
	check("client_finished_hash", clientHash[:])
	p, err := h.provisional(hs, c, s)
	a.NoError(err)
	defer p.discard()
	check("client_finished", p.f[22:])
	check("confirmation", p.f[:])
	out, err := deliver(t, x.c, flight)
	a.NoError(err)
	a.Equal([][]byte{p.f[:]}, out.wire)
	final := h.transcript(c, s, p.f[:])
	check("tfinal", final[:])
	a.Equal(final, p.keys.final)
	root, err := expand(hs, domain.BrokerTrafficSecret.Prefix(), final[:], 64)
	a.NoError(err)
	check("traffic_secret", root)
	clear(root)
	a.Equal(p, x.c.state.pending)
	for name, dir := range map[string]direction{"c2s": p.keys.c2s, "s2c": p.keys.s2c} {
		check(name+"_key", dir.key[:])
		check(name+"_nonce_base", dir.base[:])
	}
	check("ready_key", p.ready[:])
	plain := x.s.state.limits.wire()
	check("ready_plaintext", plain[:])
	x.s.state.pending = p
	x.s.state.setFlight(kindConfirm, flight)
	x.f = out.wire[0]
	x.issueReady(t)
	check("ready_ad", x.ready[:38])
	check("ready", x.ready)
	out, err = x.c.feed(x.c.state.route, x.ready)
	a.NoError(err)
	a.Zero(out)
	a.Equal(x.s.state.limits, x.c.state.limits)
	a.Equal(x.s.state.channel, x.c.state.channel)
	a.Equal(x.s.state.pending.keys, x.c.state.pending.keys)
	a.Len(v.Expected, n)

	// Also exercise a new encapsulation and both signatures over
	// the frozen client input. No production key injection is used.
	y := v.start(t)
	y.complete(t)
	a.Equal(x.client, y.client)
	a.False(bytes.Equal(s, logical(y.server, 26)))
	a.NotEqual(final, y.s.state.pending.keys.final)
	a.Equal(y.s.state.pending.keys, y.c.state.pending.keys)
}

func rejectSetup() []rejection {
	return []rejection{
		{"probe", 4, 1, "version", false},
		{"probe", 22, 3, "wire", false},
		{"cookie", 6, 1, "flight", false},
		{"cookie", 36, 1, "cookie", false},
		{"client_fragment_0", 124, 4, "wire", false},
		{"client_fragment_1", 27, 1, "source", false},
		{"client_fragment_1", 60, 1, "cookie", false},
		{"client_fragment_0", 129, 1, "wire", true},
		{"client_fragment_1", 128, 1, "commitment", true},
		{"broker_fragment_0", 26, 3, "wire", true},
		{"broker_fragment_0", 27, 1, "wire", true},
		{"broker_fragment_0", 43, 1, "proof", true},
		{"broker_fragment_1", 171, 1, "identity", true},
		{"broker_fragment_3", 109, 1, "proof", true},
		{"broker_fragment_3", 173, 1, "proof", true},
		{"broker_fragment_6", 410, 1, "finished", true},
		{"confirmation", 22, 1, "finished", true},
		{"ready", 22, 1, "ready", true},
		{"ready", 38, 1, "ready", true},
		{"ready", 85, 1, "ready", true},
	}
}

func (v setupVector) raw(t testing.TB, name string) []byte {
	t.Helper()
	s, ok := v.Expected[name+"_hex"]
	require.New(t).True(ok)
	return decodeHex(t, s)
}

func (v setupVector) reject(t testing.TB, tc rejection) {
	t.Helper()
	a := require.New(t)
	x := v.start(t)
	wire := v.raw(t, tc.Packet)
	wire[tc.Offset] ^= tc.Xor
	want := map[string]error{
		"wire": errWire, "version": errVersion, "source": errSource,
		"cookie": errCookie, "flight": errFlight, "commitment": errCommitment,
		"identity": errIdentity, "proof": errProof, "finished": errFinished, "ready": errReady,
	}[tc.Reason]
	a.Error(want)
	var out setupResult
	var err error
	var receiver setupAttempt
	switch tc.Packet {
	case "probe":
		reply, e := x.cookies.issue(x.s.state.route.remote, wire)
		a.ErrorIs(e, want)
		a.Nil(reply)
		return
	case "cookie":
		receiver = x.c
		out, err = x.c.feed(x.c.state.route, wire)
		if err == nil {
			// The client cannot check the broker's private MAC.
			receiver = x.s
			a.Len(out.wire, 2)
			out, err = x.s.feed(x.s.state.route, out.wire[0])
		}
	case "client_fragment_0", "client_fragment_1":
		x.toClientHello(t)
		receiver = x.s
		for i := range x.client {
			if tc.Packet == fmt.Sprintf("client_fragment_%d", i) {
				x.client[i] = wire
			}
		}
		out, err = deliver(t, x.s, x.client)
	default:
		x.toClientHello(t)
		receiver = x.c
		flight := make([][]byte, 7)
		for i := range flight {
			k := fmt.Sprintf("broker_fragment_%d", i)
			flight[i] = v.raw(t, k)
			if tc.Packet == k {
				flight[i] = wire
			}
		}
		out, err = deliver(t, x.c, flight)
		if tc.Packet == "confirmation" || tc.Packet == "ready" {
			a.NoError(err)
			a.Equal([][]byte{v.raw(t, "confirmation")}, out.wire)
			if tc.Packet == "confirmation" {
				receiver = x.s
				// Reconstruct the broker's exact provisional state
				// without performing a second signing exchange.
				x.s.state.pending = x.c.state.pending
				x.c.state.pending = nil
				x.s.state.setFlight(kindConfirm, flight)
			}
			out, err = receiver.feed(receiver.state.route, wire)
		}
	}
	a.ErrorIs(err, want)
	a.Zero(out)
	if tc.Retire {
		checkDisposed(t, receiver)
	} else {
		a.NotZero(receiver.state.expect)
		a.Nil(receiver.state.pending)
	}
}

func TestSetupVectors(t *testing.T) {
	cases := load(t, "setup", func() []setupVector { return []setupVector{captureSetup(t)} })
	a := require.New(t)
	a.Len(cases, 1)
	v := cases[0]
	a.Equal("broker.setup", v.ID)
	v.replay(t, false)
	a.Equal(rejectSetup(), v.Reject)
	for _, tc := range v.Reject {
		t.Run(fmt.Sprintf("%s-%d", tc.Packet, tc.Offset), func(t *testing.T) {
			v.reject(t, tc)
		})
	}
}
