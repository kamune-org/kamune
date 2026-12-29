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

func deployment(t testing.TB) peercred.Deployment {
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

func TestHellos(t *testing.T) {
	d := deployment(t)
	priv, text := testAccess(t)
	for _, tc := range []struct {
		name   string
		access accessPolicy
		mode   byte
	}{
		{"public", publicAccess(), 1},
		{"private", priv, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			client := publicAccess()
			if tc.mode == 2 {
				var err error
				client, err = privateAccess(text)
				a.NoError(err)
			}
			attempt, c, err := begin(client)
			a.NoError(err)
			defer attempt.discard()
			a.Len(c, 1286)
			a.Equal([]byte{'K', 'R', 3, 3, 1, tc.mode}, c[:6])
			a.Equal(tc.mode == 1, bytes.Equal(make([]byte, 32), c[1254:]))
			a.Equal(tc.mode == 1, len(attempt.pending.mix) == 0)
			retry, c2, err := begin(client)
			a.NoError(err)
			defer retry.discard()
			a.NotEqual(c[6:38], c2[6:38])
			a.NotEqual(c[38:1254], c2[38:1254])
			client.discard()
			first, s, err := answer(tc.access, d.Relay(), c)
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
			second, s2, err := answer(tc.access, d.Relay(), c)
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
				checkRedacted(t, v)
			}
			_, err = attempt.finish(s2)
			a.ErrorIs(err, errConsumed)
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

func refuse(t *testing.T, access accessPolicy, signer peercred.RelaySigner, c []byte, want error) {
	t.Helper()
	a := require.New(t)
	waiting, s, err := answer(access, signer, c)
	a.ErrorIs(err, want)
	a.Nil(s)
	a.Zero(waiting)
}

func TestClientHelloRejection(t *testing.T) {
	a := require.New(t)
	d := deployment(t)
	priv, _ := testAccess(t)
	wrong, _ := testAccess(t)
	pub := publicAccess()
	for _, access := range []accessPolicy{priv, pub} {
		attempt, c, err := begin(access)
		a.NoError(err)
		attempt.discard()
		reject := func(raw []byte, want error) { refuse(t, access, d.Relay(), raw, want) }
		refuse(t, accessPolicy{}, d.Relay(), c, errAccess)
		refuse(t, access, peercred.RelaySigner{}, c, errIdentity)
		for _, size := range []int{0, 4, 5, 37, 1253, 1254, 1285} {
			reject(c[:size], errHeader)
		}
		reject(append(bytes.Clone(c), 0), errHeader)
		reject(append([]byte{'K', 'R', 3, 3, 1, 1}, c[5:]...), errHeader)
		for _, tc := range []struct {
			index int
			want  error
		}{
			{0, errHeader}, {1, errHeader}, {2, errVersion}, {3, errHeader},
			{4, errHeader}, {5, errMode}, {1254, errBinder}, {1285, errBinder},
		} {
			raw := bytes.Clone(c)
			raw[tc.index] ^= 1
			reject(raw, tc.want)
		}
		if c[5] == 2 {
			for _, i := range []int{6, 37, 38, 1221, 1253} {
				raw := bytes.Clone(c)
				raw[i] ^= 1
				reject(raw, errBinder)
			}
			refuse(t, wrong, d.Relay(), c, errBinder)
			refuse(t, pub, d.Relay(), c, errMode)
		} else {
			refuse(t, priv, d.Relay(), c, errMode)
		}
		for _, badKey := range []func([]byte){
			func(b []byte) { b[38], b[39] = 255, 255 },
			func(b []byte) { clear(b[1222:1254]) },
		} {
			raw := [clientSize]byte(c)
			badKey(raw[:])
			raw[1254] ^= 1
			reject(raw[:], errBinder)
			clear(raw[1254:])
			mix, err := access.bind(&raw, true)
			a.NoError(err)
			clear(mix)
			reject(raw[:], errExchange)
		}
	}
	d.Close()
	ca, c, err := begin(pub)
	a.NoError(err)
	ca.discard()
	refuse(t, pub, d.Relay(), c, errProof)
}

// Complete a synthetic response with its own valid Finished so each
// signature or identity test reaches the intended check in isolation.
func refinish(t testing.TB, h *helloState, s []byte) {
	t.Helper()
	a := require.New(t)
	enc, err := hpke.NewRecipient(s[38:1158], h.key, hpke.HKDFSHA512(),
		hpke.ExportOnly(), domain.RelayKEXInfo.Prefix())
	a.NoError(err)
	hs, err := extract(enc, h.mix)
	a.NoError(err)
	defer clear(hs)
	f, err := computeFinished(hs, transcript(h.wire[:], s[:6517]))
	a.NoError(err)
	copy(s[6517:], f)
}

func TestServerHelloRejection(t *testing.T) {
	a := require.New(t)
	d := deployment(t)
	priv, _ := testAccess(t)
	for _, access := range []accessPolicy{publicAccess(), priv} {
		original, c, err := begin(access)
		a.NoError(err)
		defer original.discard()
		waiting, s, err := answer(access, d.Relay(), c)
		a.NoError(err)
		waiting.discard()
		h := original.pending
		reject := func(raw []byte, want error) {
			t.Helper()
			// Test-only reconstruction of the same frozen client attempt.
			p := clientAttempt{pending: &helloState{wire: h.wire, key: h.key, mix: bytes.Clone(h.mix)}}
			alias := p
			out, err := p.finish(raw)
			a.ErrorIs(err, want)
			a.Zero(out)
			a.Nil(alias.pending.key)
			a.Nil(alias.pending.mix)
			_, err = alias.finish(s)
			a.ErrorIs(err, errConsumed)
		}
		for _, n := range []int{0, 5, 38, 1158, 3143, 3144, 3208, 6517, 6580} {
			reject(s[:n], errHeader)
		}
		reject(append(bytes.Clone(s), 0), errHeader)
		reject(append([]byte{'K', 'R', 3, 4, 1, 1}, s[5:]...), errHeader)
		for _, tc := range []struct {
			idx  int
			want error
		}{
			{0, errHeader}, {1, errHeader}, {2, errVersion}, {3, errHeader},
			{4, errHeader}, {5, errMode}, {6, errProof}, {37, errProof},
			{38, errProof}, {1157, errProof}, {1158, errIdentity}, {1159, errIdentity},
			{3143, errProof}, {3144, errProof}, {3207, errProof},
			{3208, errProof}, {6516, errProof}, {6517, errFinished}, {6580, errFinished},
		} {
			raw := bytes.Clone(s)
			raw[tc.idx] ^= 1
			if tc.idx >= 1158 && tc.idx < 6517 {
				refinish(t, h, raw)
			}
			reject(raw, tc.want)
		}
		for _, bounds := range [][2]int{{3144, 3208}, {3208, 6517}} {
			raw := bytes.Clone(s)
			clear(raw[bounds[0]:bounds[1]])
			refinish(t, h, raw)
			reject(raw, errProof)
		}
		raw := bytes.Clone(s)
		proof, err := d.Broker().SignBroker(transcript(c, s[:3144]))
		a.NoError(err)
		copy(raw[3144:], proof)
		refinish(t, h, raw)
		reject(raw, errProof)

		for _, lowOrder := range []bool{true, false} {
			raw := bytes.Clone(s)
			if lowOrder {
				clear(raw[1126:1158])
			} else {
				raw[38] ^= 1
			}
			sig, err := d.Relay().SignRelay(transcript(c, raw[:3144]))
			a.NoError(err)
			copy(raw[3144:], sig)
			if lowOrder {
				reject(raw, errExchange)
			} else {
				reject(raw, errFinished)
			}
		}

		fresh, _, err := begin(access)
		a.NoError(err)
		_, err = fresh.finish(s)
		a.ErrorIs(err, errProof)
	}
}

func TestAttemptConsumedOnce(t *testing.T) {
	a := require.New(t)
	d := deployment(t)
	acc, _ := testAccess(t)
	p, c, err := begin(acc)
	a.NoError(err)
	c[6] ^= 1
	refuse(t, acc, d.Relay(), c, errBinder)
	c = bytes.Clone(p.pending.wire[:])
	wait, s, err := answer(acc, d.Relay(), c)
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
			a.ErrorIs(err, errConsumed)
		}
	}
	a.Equal(1, success)
	p, _, err = begin(acc)
	a.NoError(err)
	alias := p
	mix := p.pending.mix
	p.discard()
	a.Equal(make([]byte, sha512.Size), mix)
	_, err = alias.finish(s)
	a.ErrorIs(err, errConsumed)
	_, err = (clientAttempt{}).finish(s)
	a.ErrorIs(err, errConsumed)
}

func TestProofIsOnlyACandidate(t *testing.T) {
	a := require.New(t)
	access := publicAccess()
	d := deployment(t)
	var seeds [64]byte
	for i := range seeds {
		seeds[i] = byte(i)
	}
	change := bytes.Repeat([]byte{91}, 32)
	for _, pair := range [][2][]byte{{change, seeds[32:]}, {seeds[:32], change}} {
		alternate, err := peercred.DeploymentFromSeeds(pair[0], pair[1])
		a.NoError(err)
		t.Cleanup(alternate.Close)
		attempt, c, err := begin(access)
		a.NoError(err)
		waiting, s, err := answer(access, alternate.Relay(), c)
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

func BenchmarkHellos(b *testing.B) {
	d := deployment(b)
	priv, _ := testAccess(b)
	for name, acc := range map[string]accessPolicy{"public": publicAccess(), "private": priv} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				attempt, c, err := begin(acc)
				if err != nil {
					b.Fatal(err)
				}
				waiting, s, err := answer(acc, d.Relay(), c)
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
