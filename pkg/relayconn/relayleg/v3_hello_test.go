package relayleg

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha512"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
)

func deploymentV3(t testing.TB) peercred.Deployment {
	t.Helper()
	var seeds [64]byte
	for i := range seeds {
		seeds[i] = byte(i)
	}
	d, err := peercred.DeploymentFromSeeds(seeds[:32], seeds[32:])
	require.New(t).NoError(err)
	t.Cleanup(d.Close)
	return d
}

func TestV3Hellos(t *testing.T) {
	d := deploymentV3(t)
	priv, text := testAccessV3(t)
	for _, tc := range []struct {
		name   string
		access v3Access
		mode   byte
	}{
		{"public", publicV3(), 1},
		{"private", priv, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			client := publicV3()
			if tc.mode == 2 {
				var err error
				client, err = privateV3(text)
				a.NoError(err)
			}
			attempt, c, err := beginV3(client)
			a.NoError(err)
			defer attempt.discard()
			a.Len(c, 1286)
			a.Equal([]byte{'K', 'R', 3, 3, 1, tc.mode}, c[:6])
			a.Equal(tc.mode == 1, bytes.Equal(make([]byte, 32), c[1254:]))
			a.Equal(tc.mode == 1, len(attempt.pending.mix) == 0)
			retry, c2, err := beginV3(client)
			a.NoError(err)
			defer retry.discard()
			a.NotEqual(c[6:38], c2[6:38])
			a.NotEqual(c[38:1254], c2[38:1254])
			client.discard()
			first, s, err := answerV3(tc.access, d.Relay(), c)
			a.NoError(err)
			defer first.discard()
			a.Len(s, 6581)
			a.Equal([]byte{'K', 'R', 3, 4, 1, tc.mode}, s[:6])
			identity, err := d.Identity().MarshalBinary()
			a.NoError(err)
			a.Equal(identity, s[1158:3144])
			a.False(bytes.Contains(c, identity))
			if tc.mode == 2 {
				a.False(bytes.Contains(c, tc.access.state.key[:]))
				a.False(bytes.Contains(s, tc.access.state.key[:]))
			}
			// An identical valid hello prompts a fresh exchange, never
			// registration or reuse of the previous traffic material.
			second, s2, err := answerV3(tc.access, d.Relay(), c)
			a.NoError(err)
			defer second.discard()
			a.NotEqual(s[6:38], s2[6:38])
			a.NotEqual(s[38:1158], s2[38:1158])
			a.NotEqual(first.server.keys.c2s, second.server.keys.c2s)
			a.NotEqual(first.server.keys.s2c, second.server.keys.s2c)
			a.NotEqual(first.server.keys.c2s, first.server.keys.s2c)
			// Reuse of the caller's send buffer does not change the transcript.
			clear(c)
			mix := attempt.pending.mix
			candidate, err := attempt.finish(s)
			a.NoError(err)
			defer candidate.discard()
			clear(s)
			a.Nil(attempt.pending.key)
			a.Nil(attempt.pending.mix)
			if tc.mode == 1 {
				a.Nil(mix)
			} else {
				a.Equal(make([]byte, sha512.Size), mix)
			}
			a.Equal(d.Identity(), candidate.client.id)
			a.Equal(first.server.keys, candidate.client.keys)
			a.NotSame(first.server.keys, candidate.client.keys)
			for _, v := range []any{retry, retry.pending, candidate, first, first.server, first.server.keys, first.server.keys.s2c} {
				checkRedactedV3(t, v)
			}
			_, err = attempt.finish(s2)
			a.ErrorIs(err, errV3Consumed)
			alias := candidate
			keys := alias.client.keys
			candidate.discard()
			a.Zero(*keys)
			a.Nil(alias.client.keys)
			a.Zero(alias.client.id)
			a.NotZero(*first.server.keys)
			keys = first.server.keys
			first.discard()
			a.Zero(*keys)
		})
	}
}

func refuseV3(t *testing.T, access v3Access, signer peercred.RelaySigner, c []byte, want error) {
	t.Helper()
	a := require.New(t)
	waiting, s, err := answerV3(access, signer, c)
	a.ErrorIs(err, want)
	a.Nil(s)
	a.Zero(waiting)
}

func TestV3ClientHelloRejection(t *testing.T) {
	a := require.New(t)
	d := deploymentV3(t)
	priv, _ := testAccessV3(t)
	wrong, _ := testAccessV3(t)
	pub := publicV3()
	for _, access := range []v3Access{priv, pub} {
		attempt, c, err := beginV3(access)
		a.NoError(err)
		attempt.discard()
		reject := func(raw []byte, want error) { refuseV3(t, access, d.Relay(), raw, want) }
		refuseV3(t, v3Access{}, d.Relay(), c, errV3Access)
		refuseV3(t, access, peercred.RelaySigner{}, c, errV3Identity)
		for _, size := range []int{0, 4, 5, 37, 1253, 1254, 1285} {
			reject(c[:size], errV3Header)
		}
		reject(append(bytes.Clone(c), 0), errV3Header)
		reject(append([]byte{'K', 'R', 3, 3, 1, 1}, c[5:]...), errV3Header)
		for _, tc := range []struct {
			index int
			want  error
		}{
			{0, errV3Header}, {1, errV3Header}, {2, errV3Version}, {3, errV3Header},
			{4, errV3Header}, {5, errV3Mode}, {1254, errV3Binder}, {1285, errV3Binder},
		} {
			raw := bytes.Clone(c)
			raw[tc.index] ^= 1
			reject(raw, tc.want)
		}
		if c[5] == 2 {
			for _, i := range []int{6, 37, 38, 1221, 1253} {
				raw := bytes.Clone(c)
				raw[i] ^= 1
				reject(raw, errV3Binder)
			}
			refuseV3(t, wrong, d.Relay(), c, errV3Binder)
			refuseV3(t, pub, d.Relay(), c, errV3Mode)
		} else {
			refuseV3(t, priv, d.Relay(), c, errV3Mode)
		}
		for _, badKey := range []func([]byte){
			func(b []byte) { b[38], b[39] = 255, 255 },
			func(b []byte) { clear(b[1222:1254]) },
		} {
			raw := [v3ClientSize]byte(c)
			badKey(raw[:])
			raw[1254] ^= 1
			reject(raw[:], errV3Binder)
			clear(raw[1254:])
			mix, err := access.bind(&raw, true)
			a.NoError(err)
			clear(mix)
			reject(raw[:], errV3Exchange)
		}
	}
	d.Close()
	ca, c, err := beginV3(pub)
	a.NoError(err)
	ca.discard()
	refuseV3(t, pub, d.Relay(), c, errV3Proof)
}

// Complete a synthetic response with its own valid Finished so each
// signature or identity test reaches the intended check in isolation.
func refinishV3(t testing.TB, h *v3Hello, s []byte) {
	t.Helper()
	a := require.New(t)
	enc, err := hpke.NewRecipient(s[38:1158], h.key, hpke.HKDFSHA512(),
		hpke.ExportOnly(), domain.RelayKEXInfo.Prefix())
	a.NoError(err)
	hs, err := extractV3(enc, h.mix)
	a.NoError(err)
	defer clear(hs)
	f, err := finishedV3(hs, transcriptV3(h.wire[:], s[:6517]))
	a.NoError(err)
	copy(s[6517:], f)
}

func TestV3ServerHelloRejection(t *testing.T) {
	a := require.New(t)
	d := deploymentV3(t)
	priv, _ := testAccessV3(t)
	for _, access := range []v3Access{publicV3(), priv} {
		original, c, err := beginV3(access)
		a.NoError(err)
		defer original.discard()
		waiting, s, err := answerV3(access, d.Relay(), c)
		a.NoError(err)
		waiting.discard()
		h := original.pending
		reject := func(raw []byte, want error) {
			t.Helper()
			// Test-only reconstruction of the same frozen client attempt.
			p := v3Attempt{pending: &v3Hello{wire: h.wire, key: h.key, mix: bytes.Clone(h.mix)}}
			alias := p
			out, err := p.finish(raw)
			a.ErrorIs(err, want)
			a.Zero(out)
			a.Nil(alias.pending.key)
			a.Nil(alias.pending.mix)
			_, err = alias.finish(s)
			a.ErrorIs(err, errV3Consumed)
		}
		for _, n := range []int{0, 5, 38, 1158, 3143, 3144, 3208, 6517, 6580} {
			reject(s[:n], errV3Header)
		}
		reject(append(bytes.Clone(s), 0), errV3Header)
		reject(append([]byte{'K', 'R', 3, 4, 1, 1}, s[5:]...), errV3Header)
		for _, tc := range []struct {
			idx  int
			want error
		}{
			{0, errV3Header}, {1, errV3Header}, {2, errV3Version}, {3, errV3Header},
			{4, errV3Header}, {5, errV3Mode}, {6, errV3Proof}, {37, errV3Proof},
			{38, errV3Proof}, {1157, errV3Proof}, {1158, errV3Identity}, {1159, errV3Identity},
			{3143, errV3Proof}, {3144, errV3Proof}, {3207, errV3Proof},
			{3208, errV3Proof}, {6516, errV3Proof}, {6517, errV3Finished}, {6580, errV3Finished},
		} {
			raw := bytes.Clone(s)
			raw[tc.idx] ^= 1
			if tc.idx >= 1158 && tc.idx < 6517 {
				refinishV3(t, h, raw)
			}
			reject(raw, tc.want)
		}
		for _, bounds := range [][2]int{{3144, 3208}, {3208, 6517}} {
			raw := bytes.Clone(s)
			clear(raw[bounds[0]:bounds[1]])
			refinishV3(t, h, raw)
			reject(raw, errV3Proof)
		}
		raw := bytes.Clone(s)
		proof, err := d.Broker().SignBroker(transcriptV3(c, s[:3144]))
		a.NoError(err)
		copy(raw[3144:], proof)
		refinishV3(t, h, raw)
		reject(raw, errV3Proof)

		for _, lowOrder := range []bool{true, false} {
			raw := bytes.Clone(s)
			if lowOrder {
				clear(raw[1126:1158])
			} else {
				raw[38] ^= 1
			}
			sig, err := d.Relay().SignRelay(transcriptV3(c, raw[:3144]))
			a.NoError(err)
			copy(raw[3144:], sig)
			if lowOrder {
				reject(raw, errV3Exchange)
			} else {
				reject(raw, errV3Finished)
			}
		}

		fresh, _, err := beginV3(access)
		a.NoError(err)
		_, err = fresh.finish(s)
		a.ErrorIs(err, errV3Proof)
	}
}

func TestV3AttemptConsumedOnce(t *testing.T) {
	a := require.New(t)
	d := deploymentV3(t)
	acc, _ := testAccessV3(t)
	p, c, err := beginV3(acc)
	a.NoError(err)
	c[6] ^= 1
	refuseV3(t, acc, d.Relay(), c, errV3Binder)
	c = bytes.Clone(p.pending.wire[:])
	wait, s, err := answerV3(acc, d.Relay(), c)
	a.NoError(err)
	defer wait.discard()
	results := make(chan error, 16)
	var wg sync.WaitGroup
	for range cap(results) {
		alias := p
		wg.Go(func() {
			output, err := alias.finish(s)
			output.discard()
			results <- err
		})
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else {
			a.ErrorIs(err, errV3Consumed)
		}
	}
	a.Equal(1, success)
	p, _, err = beginV3(acc)
	a.NoError(err)
	alias := p
	mix := p.pending.mix
	p.discard()
	a.Equal(make([]byte, sha512.Size), mix)
	_, err = alias.finish(s)
	a.ErrorIs(err, errV3Consumed)
	_, err = (v3Attempt{}).finish(s)
	a.ErrorIs(err, errV3Consumed)
}

func TestV3ProofIsOnlyACandidate(t *testing.T) {
	a := require.New(t)
	access := publicV3()
	d := deploymentV3(t)
	var seeds [64]byte
	for i := range seeds {
		seeds[i] = byte(i)
	}
	change := bytes.Repeat([]byte{91}, 32)
	for _, pair := range [][2][]byte{{change, seeds[32:]}, {seeds[:32], change}} {
		alternate, err := peercred.DeploymentFromSeeds(pair[0], pair[1])
		a.NoError(err)
		t.Cleanup(alternate.Close)
		attempt, c, err := beginV3(access)
		a.NoError(err)
		waiting, s, err := answerV3(access, alternate.Relay(), c)
		a.NoError(err)
		waiting.discard()
		// A valid new proof returns the presented identity for an
		// independent trust check. It cannot replace the old pin.
		candidate, err := attempt.finish(s)
		a.NoError(err)
		a.Equal(alternate.Identity(), candidate.client.id)
		a.NotEqual(d.Identity(), candidate.client.id)
		candidate.discard()
	}
}

func BenchmarkV3Hellos(b *testing.B) {
	d := deploymentV3(b)
	priv, _ := testAccessV3(b)
	for name, acc := range map[string]v3Access{"public": publicV3(), "private": priv} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				attempt, c, err := beginV3(acc)
				if err != nil {
					b.Fatal(err)
				}
				waiting, s, err := answerV3(acc, d.Relay(), c)
				if err != nil {
					b.Fatal(err)
				}
				candidate, err := attempt.finish(s)
				if err != nil {
					b.Fatal(err)
				}
				candidate.discard()
				waiting.discard()
			}
		})
	}
}
