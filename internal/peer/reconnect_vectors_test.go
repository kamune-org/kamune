package peer

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

type reconnectVector struct {
	ID    string `json:"id"`
	Input struct {
		Source string `json:"source"`
	} `json:"input"`
	Expected struct {
		Generation string `json:"generation_hex"`
		Session    string `json:"session_id"`
		Exporter   string `json:"exporter_hex"`
		P          string `json:"p_hex"`
		Root       string `json:"reconnect_root_hex"`
	} `json:"expected"`
}

type rootExample struct {
	source string
	keys   *connectionKeys
	roles  [2]peercred.Key
	gen    generation
}

// A source ID selects a complete recording in peer-pairing.json or
// peer-outcomes.json. Authenticate each, resolving any replacement to
// the newly confirmed generation. No frozen expected output supplies a
// secret, identity, session ID or generation to the next derivation.
func rootExamples(t testing.TB) []rootExample {
	t.Helper()
	a := require.New(t)
	var result []rootExample
	paired := readVectors[pairingVector](t, "pairing", nil)
	pairs := pairingCases()
	a.Len(paired, len(pairs))
	for i, tc := range pairs {
		keys, roles, g := paired[i].check(t, tc)
		result = append(result, rootExample{tc.id, keys, roles, g})
	}
	recordings := readVectors[recording](t, "outcomes", nil)
	outcomes := outcomeCases()
	a.Len(recordings, len(outcomes))
	for i, tc := range outcomes {
		if tc.req.id == "" || !tc.req.permitsSuccess(tc.d) {
			continue
		}
		v := recordings[i]
		a.Equal(tc.id, v.ID)
		v.checkHello(t)
		v.checkKeys(t, v.replayAs(t, confirm, tc.req, tc.d))
		h := v.replayAs(t, confirm, tc.req, tc.d)
		g := h.result.generation
		a.NotZero(g)
		a.Equal(h.req.generation, g)
		keys, err := h.derive()
		a.NoError(err)
		t.Cleanup(keys.discard)
		roles := [2]peercred.Key{v.key(t, "initiator"), v.key(t, "responder")}
		result = append(result, rootExample{tc.id, keys, roles, g})
	}
	a.Len(result, 8)
	return result
}

func (e rootExample) derive(t testing.TB, side int) ([]byte, []byte) {
	t.Helper()
	a := require.New(t)
	local, remote := e.roles[side].Identity(), e.roles[1-side].Identity()
	p, _, err := pairPrefix(local, remote, e.gen)
	a.NoError(err)
	root, err := reconnectRoot(e.keys.exporter, local, remote, e.gen, e.keys.id)
	a.NoError(err)
	t.Cleanup(func() { clear(root) })
	return p, root
}

func TestReconnectVectors(t *testing.T) {
	a := require.New(t)
	sources := rootExamples(t)
	frozen := readVectors(t, "reconnect", func() []reconnectVector {
		var list []reconnectVector
		for _, e := range sources {
			v := reconnectVector{ID: "reconnect." + e.source}
			v.Input.Source = e.source
			out := &v.Expected
			out.Generation = hex.EncodeToString(e.gen[:])
			out.Session = string(e.keys.id)
			out.Exporter = hex.EncodeToString(e.keys.exporter)
			p, root := e.derive(t, 0)
			out.P = hex.EncodeToString(p)
			out.Root = hex.EncodeToString(root)
			list = append(list, v)
		}
		return list
	})
	a.Len(frozen, len(sources))
	for i, e := range sources {
		t.Run(e.source, func(t *testing.T) {
			a := require.New(t)
			v := frozen[i]
			a.Equal("reconnect."+e.source, v.ID)
			a.Equal(e.source, v.Input.Source)
			out := v.Expected
			a.Equal(fromHex(t, out.Generation), e.gen[:])
			a.Equal(out.Session, string(e.keys.id))
			a.Equal(fromHex(t, out.Exporter), e.keys.exporter)
			for side := range 2 {
				p, root := e.derive(t, side)
				a.Len(p, 4005)
				a.Equal(fromHex(t, out.P), p)
				a.Len(root, 64)
				a.Equal(fromHex(t, out.Root), root)
			}
		})
	}
}
