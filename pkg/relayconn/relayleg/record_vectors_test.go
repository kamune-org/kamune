package relayleg

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

type recordVectorV3 struct {
	ID    string `json:"id"`
	Input struct {
		Source   string         `json:"hello_source,omitempty"`
		Exchange *v3HelloVector `json:"exchange,omitempty"`
	} `json:"input"`
	Expected []recordPointV3 `json:"expected"`
}

type recordPointV3 struct {
	Kind      string `json:"kind"`
	Direction byte   `json:"direction,string"`
	Sequence  uint64 `json:"sequence,string"`
	Plain     string `json:"plaintext_hex"`
	AD        string `json:"ad_hex"`
	Nonce     string `json:"nonce_hex"`
	Wire      string `json:"wire_hex"`
}

type flightV3 struct {
	direction byte
	name      string
}

func recordExamplesV3(t testing.TB) map[string][]byte {
	t.Helper()
	a := require.New(t)
	raw, err := os.ReadFile(v3VectorDir + "peer-new.json")
	a.NoError(err)
	var data v3Vectors[struct {
		ID    string            `json:"id"`
		Input map[string]string `json:"input"`
	}]
	a.NoError(json.Unmarshal(raw, &data))
	a.Equal(v3VectorFormat, data.Format)
	a.Len(data.Cases, 1)
	a.Equal("peer.new", data.Cases[0].ID)
	frames := fixturesV3()
	for _, name := range []string{"client_hello", "server_hello"} {
		peer := hexV3(t, data.Cases[0].Input[name+"_hex"])
		a.NotEmpty(peer)
		frames[name] = messageV3(peer)
	}
	token := bytes.Repeat([]byte{0x61}, 32)
	reusable := fieldV3(nil, 1, token)
	reusable = numberV3(reusable, 2, 1)
	frames["listen"] = fieldV3(nil, 1, numberV3(reusable, 3, 2))
	response := fieldV3(nil, 1, token)
	response = numberV3(response, 2, 600)
	response = numberV3(response, 3, 3600)
	frames["listening"] = fieldV3(nil, 2, numberV3(response, 4, 2))
	return frames
}

// Use each transcript for exactly one flight list. Further outcomes
// require fresh hellos to avoid repeating any (key, nonce) pair.
func recordsV3(id string) []flightV3 {
	switch id {
	case "relay.listener":
		return []flightV3{{1, "create"}, {2, "registered"}, {2, "matched"},
			{2, "client_hello"}, {1, "server_hello"}, {1, "ping"}, {2, "pong"}}
	case "relay.dialer":
		return []flightV3{{1, "join"}, {2, "registered"}, {1, "client_hello"},
			{2, "server_hello"}, {2, "ping"}, {1, "pong"}}
	case "relay.refusal":
		return []flightV3{{1, "join"}, {2, "refused"}}
	case "relay.reusable":
		return []flightV3{{1, "listen"}, {2, "listening"}, {2, "client_hello"},
			{1, "server_hello"}}
	}
	return nil
}

func (v *recordVectorV3) exercise(
	t testing.TB, hello v3HelloVector, capture bool,
) {
	t.Helper()
	a := require.New(t)
	hello.replay(t, false)
	access := hello.policy(t)
	p := hello.attempt(t, access)
	candidate, err := p.finish(hexV3(t, hello.Expected["server_hello_hex"]))
	a.NoError(err)
	defer candidate.discard()
	// Test-only server reconstruction after replaying both check points.
	serverKeys := *candidate.client.keys
	waiting := v3AwaitRegister{server: &v3Provisional{keys: &serverKeys, id: candidate.client.id}}
	defer waiting.discard()
	wire := new(captureV3)
	client, err := takeRecordsV3(candidate.client, true, wire)
	a.NoError(err)
	defer client.close()
	server, err := takeRecordsV3(waiting.server, false, wire)
	a.NoError(err)
	defer server.close()
	frames := recordExamplesV3(t)
	flights := recordsV3(v.ID)
	a.NotEmpty(flights)
	if !capture {
		a.Len(v.Expected, len(flights))
	}
	for i, flight := range flights {
		tx, rx := client, server
		seq, dir := tx.leg.c2s.seq, tx.leg.keys.c2s
		if flight.direction == 2 {
			tx, rx = server, client
			seq, dir = tx.leg.s2c.seq, tx.leg.keys.s2c
		}
		plain := frames[flight.name]
		a.NotEmpty(plain)
		var nonce [24]byte
		nonceAt(&nonce, dir.base, seq)
		ad := recordADV3(&tx.leg.keys.final, flight.direction, seq)
		a.NoError(tx.send(t.Context(), plain))
		a.Len(wire.frames, 1)
		point := recordPointV3{
			Kind: flight.name, Direction: flight.direction, Sequence: seq,
			Plain: hex.EncodeToString(plain), AD: hex.EncodeToString(ad),
			Nonce: hex.EncodeToString(nonce[:]), Wire: hex.EncodeToString(wire.frames[0]),
		}
		if capture {
			v.Expected = append(v.Expected, point)
		} else {
			a.Equal(v.Expected[i], point)
			wire.frames[0] = hexV3(t, v.Expected[i].Wire)
		}
		got, err := rx.receive(t.Context())
		a.NoError(err)
		a.Equal(plain, got)
		if i == 1 && flight.name != "refused" {
			appliedV3(t, client)
			appliedV3(t, server)
		}
	}
}

func TestV3RecordVectors(t *testing.T) {
	a := require.New(t)
	hellos := loadV3[v3HelloVector](t, "hellos", nil)
	a.Len(hellos, 2)
	ids := []string{"relay.listener", "relay.dialer", "relay.refusal", "relay.reusable"}
	cases := loadV3(t, "records", func() []recordVectorV3 {
		out := make([]recordVectorV3, len(ids))
		for i, id := range ids {
			v := &out[i]
			v.ID = id
			h := hellos[i%2]
			if i < 2 {
				v.Input.Source = h.ID
			} else {
				h = captureHelloV3(t, i%2 == 1)
				v.Input.Exchange = &h
			}
			v.exercise(t, h, true)
		}
		return out
	})
	a.Len(cases, len(ids))
	seen := map[string]bool{}
	for i, v := range cases {
		a.Equal(ids[i], v.ID)
		h := hellos[i%2]
		if i < 2 {
			a.Equal(h.ID, v.Input.Source)
			a.Nil(v.Input.Exchange)
		} else {
			a.Empty(v.Input.Source)
			a.NotNil(v.Input.Exchange)
			a.Equal(h.ID, v.Input.Exchange.ID)
			h = *v.Input.Exchange
		}
		for _, name := range []string{"c2s_key_hex", "s2c_key_hex"} {
			key := h.Expected[name]
			a.False(seen[key])
			seen[key] = true
		}
		t.Run(v.ID, func(t *testing.T) { v.exercise(t, h, false) })
	}
}
