package peer

import (
	"crypto/hpke"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kamune-org/kamune/internal/domain"
	"github.com/kamune-org/kamune/internal/peercred"
)

type checkpoint struct {
	Key       string `json:"key_hex"`
	AD        string `json:"ad_hex"`
	Signature string `json:"signature_hash_hex,omitempty"`
	Finished  string `json:"finished_hash_hex"`
	Event     string `json:"event_hash_hex"`
}

type recording struct {
	ID       string            `json:"id"`
	Input    map[string]string `json:"input"`
	Expected struct {
		Request   string     `json:"request_fields_hex,omitempty"`
		Decision  string     `json:"decision_fields_hex,omitempty"`
		SS        string     `json:"ss_hex"`
		HS        string     `json:"hs_hex"`
		Hello     string     `json:"hello_hash_hex"`
		Responder checkpoint `json:"responder"`
		Initiator checkpoint `json:"initiator"`
		Confirm   checkpoint `json:"confirm"`
		Traffic   string     `json:"traffic_hex,omitempty"`
		C2S       string     `json:"c2s_key_hex,omitempty"`
		S2C       string     `json:"s2c_key_hex,omitempty"`
		Exporter  string     `json:"exporter_hex,omitempty"`
		ID        string     `json:"session_id,omitempty"`
	} `json:"expected"`
}

func fromHex(t testing.TB, encoded string) []byte {
	t.Helper()
	a := require.New(t)
	a.NotEmpty(encoded)
	raw, err := hex.DecodeString(encoded)
	a.NoError(err)
	return raw
}

func recorded(t testing.TB) recording {
	t.Helper()
	a := require.New(t)
	var file struct {
		Format string      `json:"format"`
		Cases  []recording `json:"cases"`
	}
	raw, err := os.ReadFile("../../docs/rfc/testdata/v3/peer-new.json")
	a.NoError(err)
	a.NoError(json.Unmarshal(raw, &file))
	a.Equal("kamune-vectors/1", file.Format)
	a.Len(file.Cases, 1)
	a.Equal("peer.new", file.Cases[0].ID)
	return file.Cases[0]
}

func (v recording) input(t testing.TB, name string) []byte {
	t.Helper()
	return fromHex(t, v.Input[name+"_hex"])
}

// Only test code imports a previously recorded ephemeral private key.
func (v recording) hello(t testing.TB) *pendingHello {
	t.Helper()
	a := require.New(t)
	client := v.input(t, "client_hello")
	a.Len(client, 1282)
	a.Equal([]byte{3, 1}, client[:2])
	key, err := hpke.MLKEM768X25519().NewPrivateKey(v.input(t, "xwing_private"))
	a.NoError(err)
	c := &pendingHello{key: key}
	copy(c.wire[:66], client[:66])
	copy(c.wire[66:], key.PublicKey().Bytes())
	a.Equal(client, c.wire[:])
	return c
}

func TestRecordedHello(t *testing.T) {
	recorded(t).checkHello(t)
}

func (v recording) checkHello(t testing.TB) {
	t.Helper()
	a := require.New(t)
	client := v.hello(t)
	parsed, err := parseHello(client.wire[:])
	a.NoError(err)
	a.Equal(client.key.PublicKey().Bytes(), parsed.key.Bytes())
	server := v.input(t, "server_hello")
	a.Len(server, 1154)
	a.Equal([]byte{3, 2}, server[:2])
	a.EqualValues(0x647a, client.key.KEM().ID())
	a.EqualValues(3, hpke.HKDFSHA512().ID())
	a.EqualValues(0xffff, hpke.ExportOnly().ID())
	r, err := hpke.NewRecipient(server[34:], client.key,
		hpke.HKDFSHA512(), hpke.ExportOnly(), domain.PeerKEXInfo.Prefix())
	a.NoError(err)
	ss, err := r.Export(string(domain.PeerKEXExport.Prefix()), 64)
	a.NoError(err)
	a.Equal(fromHex(t, v.Expected.SS), ss)
	clear(ss)

	h, err := client.complete(server)
	a.NoError(err)
	defer h.discard()
	a.Nil(client.key)
	a.Equal(fromHex(t, v.Expected.HS), h.secret)
	a.Equal([64]byte(fromHex(t, v.Expected.Hello)), h.digest())
}

func (v recording) key(t testing.TB, who string) peercred.Key {
	t.Helper()
	a := require.New(t)
	key, err := peercred.FromSeeds(v.input(t, who+"_ed25519_seed"), v.input(t, who+"_mldsa65_seed"))
	a.NoError(err)
	t.Cleanup(key.Close)
	return key
}

// Replay the recording from a passive test observer with the captured
// recipient key. Use the inbound side for each event. Expected values
// are assertions only, never inputs to the following checkpoint.
func (v recording) replay(t testing.TB, through byte) *handshake {
	t.Helper()
	return v.replayAs(t, through,
		request{mode: wantNew, display: display{"Sam", "1.2"}},
		decision{outcome: newSession, display: display{"Robin", ""}})
}

func (v recording) replayAs(t testing.TB, through byte, req request, d decision) *handshake {
	t.Helper()
	a := require.New(t)
	h, err := v.hello(t).complete(v.input(t, "server_hello"))
	a.NoError(err)
	t.Cleanup(h.discard)
	a.Equal(fromHex(t, v.Expected.HS), h.secret)
	a.Equal([64]byte(fromHex(t, v.Expected.Hello)), h.digest())
	for _, tc := range []struct {
		name                 string
		kind                 byte
		side                 role
		size, prefix, finish int
		want                 checkpoint
	}{
		{"responder", 3, dialer, 5465, 1986, 5359, v.Expected.Responder},
		{"initiator", 4, listener, 5620, 2141, 5514, v.Expected.Initiator},
		{"confirm", 5, dialer, 238, 132, 132, v.Expected.Confirm},
	} {
		if through < tc.kind {
			break
		}
		h.side = tc.side
		wire := v.input(t, tc.name+"_wire")
		a.Len(wire, tc.size)
		a.Equal([]byte{3, tc.kind}, wire[:2])
		l, err := frameLayout(tc.kind)
		a.NoError(err)
		a.Equal(tc.size, l.wireSize())
		key, ad, err := h.protection(l, wire[:26])
		a.NoError(err)
		a.Equal(fromHex(t, tc.want.Key), key)
		a.Equal(fromHex(t, tc.want.AD), ad)
		cipher, err := chacha20poly1305.NewX(key)
		a.NoError(err)
		clear(key)
		body, err := cipher.Open(nil, wire[2:26], wire[26:], ad)
		a.NoError(err)
		a.Len(body, tc.finish+64)
		if tc.kind != 5 {
			signed, err := h.checkpoint(wire[:26], body[:tc.prefix])
			a.NoError(err)
			a.Equal(fromHex(t, tc.want.Signature), signed[:])
		}
		finished, err := h.checkpoint(wire[:26], body[:tc.finish])
		a.NoError(err)
		a.Equal(fromHex(t, tc.want.Finished), finished[:])
		mac, err := h.finished(l, wire[:26], body[:tc.finish])
		a.NoError(err)
		a.Equal(body[tc.finish:], mac)
		got, err := h.open(tc.kind, wire)
		a.NoError(err)
		if tc.kind != 5 {
			id := v.key(t, tc.name).Identity()
			a.Equal(id, got.identity)
			pin, err := id.MarshalBinary()
			a.NoError(err)
			a.Equal(pin, body[:1986])
		}
		switch tc.kind {
		case 4:
			a.Equal(req, got.request)
			fields, err := req.encode()
			a.NoError(err)
			a.Equal(fields, body[1986:2141])
		case 5:
			a.Equal(d, got.decision)
			fields, err := d.encode()
			a.NoError(err)
			a.Equal(fields, body[:132])
		}
		a.Equal([64]byte(fromHex(t, tc.want.Event)), h.digest())
	}
	return h
}

func TestRecordedAuthenticatedFrames(t *testing.T) {
	recorded(t).replay(t, confirm)
}

func TestRecordedConnectionKeys(t *testing.T) {
	v := recorded(t)
	h := v.replay(t, confirm)
	v.checkKeys(t, h)
}

func (v recording) checkKeys(t testing.TB, h *handshake) {
	t.Helper()
	a := require.New(t)
	final := h.digest()
	traffic, err := expand(h.secret, domain.PeerTrafficSecret.Prefix(), final[:], 64)
	a.NoError(err)
	a.Equal(fromHex(t, v.Expected.Traffic), traffic)
	clear(traffic)
	keys, err := h.derive()
	a.NoError(err)
	defer keys.discard()
	a.Equal(v.Expected.ID, string(keys.id))
	a.Equal(final, keys.final)
	a.Equal(fromHex(t, v.Expected.C2S), keys.c2s)
	a.Equal(fromHex(t, v.Expected.S2C), keys.s2c)
	a.Equal(fromHex(t, v.Expected.Exporter), keys.exporter)
	a.Zero(*h)
}
