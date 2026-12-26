package peer

import (
	"crypto/hpke"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/domain"
)

type checkpoint struct {
	Key       string `json:"key_hex"`
	AD        string `json:"ad_hex"`
	Signature string `json:"signature_hash_hex"`
	Finished  string `json:"finished_hash_hex"`
	Event     string `json:"event_hash_hex"`
}

type recording struct {
	ID       string            `json:"id"`
	Input    map[string]string `json:"input"`
	Expected struct {
		SS        string     `json:"ss_hex"`
		HS        string     `json:"hs_hex"`
		Hello     string     `json:"hello_hash_hex"`
		Responder checkpoint `json:"responder"`
		Initiator checkpoint `json:"initiator"`
		Confirm   checkpoint `json:"confirm"`
		Traffic   string     `json:"traffic_hex"`
		C2S       string     `json:"c2s_key_hex"`
		S2C       string     `json:"s2c_key_hex"`
		Exporter  string     `json:"exporter_hex"`
		ID        string     `json:"session_id"`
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
	a := require.New(t)
	v := recorded(t)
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
