package peer

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

// Two-party cryptographic work only. Exclude handshake, transport,
// prompts, persistence and record protection. Use fresh synthetic inputs.
func BenchmarkPairSchedule(b *testing.B) {
	lo, hi := sortedKeys(b)
	keys := [2]peercred.Key{lo, hi}
	b.ReportAllocs()
	for b.Loop() {
		var final, exporter [64]byte
		rand.Read(final[:])
		rand.Read(exporter[:])
		g, err := freshGeneration()
		if err != nil {
			b.Fatal(err)
		}
		var bindings [2]pairBinding
		var auth [2][]byte
		for i, key := range keys {
			binding, pos, err := bindPair(key.Identity(), keys[1-i].Identity(), establishPair, g, final)
			if err != nil {
				b.Fatal(err)
			}
			bindings[i] = binding
			auth[i], err = binding.authorize(key, pos)
			if err != nil {
				b.Fatal(err)
			}
		}
		var candidates [2]pairCandidate
		var confirmations [2][]byte
		for i := range bindings {
			local := &bindings[i]
			var proof [2]verifiedAuthorization
			for j, raw := range auth {
				proof[j], err = local.verify(pairPosition(j+1), raw)
				if err != nil {
					b.Fatal(err)
				}
			}
			candidates[i], err = local.derive(exporter[:], proof)
			if err != nil {
				b.Fatal(err)
			}
			m, err := candidates[i].confirmation(local, pairPosition(i+1))
			if err != nil {
				b.Fatal(err)
			}
			confirmations[i], err = m.encode()
			if err != nil {
				b.Fatal(err)
			}
		}
		for i := range bindings {
			remote := 1 - i
			m, err := parsePairPayload(confirmations[remote])
			if err != nil {
				b.Fatal(err)
			}
			if err := candidates[i].check(&bindings[i], pairPosition(remote+1), m); err != nil {
				b.Fatal(err)
			}
			candidates[i].discard()
		}
		clear(exporter[:])
	}
}

func TestPairConnectionBudgets(t *testing.T) {
	a := require.New(t)
	lo, hi := pairFresh(t)
	x, y := selectBoth(t, lo, hi, establishPair, true)
	proveBoth(t, x, y)
	confirmBoth(t, x, y)
	a.NoError(x.commit())
	a.NoError(y.commit())
	a.EqualValues(3, lo.out.count)
	a.EqualValues(3, hi.out.count)
	a.Equal(lo.out.used, hi.in.used)
	a.Equal(hi.out.used, lo.in.used)
	const tags = 6 * 16
	wire := lo.out.used + hi.out.used + tags
	a.GreaterOrEqual(wire, uint64(2*4096+4*512+tags))
	a.LessOrEqual(wire, uint64(6*maxRecord))
	t.Logf("6 records, 7046 payload bytes, %d bytes including padding and tags, excluding carrier", wire)
}
