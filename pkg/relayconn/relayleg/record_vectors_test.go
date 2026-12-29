package relayleg

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

type recordVector struct {
	ID    string `json:"id"`
	Input struct {
		Source   string       `json:"hello_source,omitempty"`
		Exchange *helloVector `json:"exchange,omitempty"`
	} `json:"input"`
	Expected []recordPoint `json:"expected"`
}

type recordPoint struct {
	Kind      string `json:"kind"`
	Direction byte   `json:"direction,string"`
	Sequence  uint64 `json:"sequence,string"`
	Plain     string `json:"plaintext_hex"`
	AD        string `json:"ad_hex"`
	Nonce     string `json:"nonce_hex"`
	Wire      string `json:"wire_hex"`
}

type flight struct {
	direction byte
	name      string
}

func recordExamples(t testing.TB) map[string][]byte {
	t.Helper()
	a := require.New(t)
	raw, err := os.ReadFile(vectorDir + "peer-new.json")
	a.NoError(err)
	var data vectors[struct {
		ID    string            `json:"id"`
		Input map[string]string `json:"input"`
	}]
	a.NoError(json.Unmarshal(raw, &data))
	a.Equal(vectorFormat, data.Format)
	a.Len(data.Cases, 1)
	a.Equal("peer.new", data.Cases[0].ID)
	frames := fixtures()
	for _, name := range []string{"client_hello", "server_hello"} {
		peer := decodeHex(t, data.Cases[0].Input[name+"_hex"])
		a.NotEmpty(peer)
		frames[name] = message(peer)
	}
	token := bytes.Repeat([]byte{0x61}, 32)
	reusable := vectorField(nil, 1, token)
	reusable = number(reusable, 2, 1)
	frames["listen"] = vectorField(nil, 1, number(reusable, 3, 2))
	response := vectorField(nil, 1, token)
	response = number(response, 2, 600)
	response = number(response, 3, 3600)
	frames["listening"] = vectorField(nil, 2, number(response, 4, 2))
	return frames
}

// Use each transcript for exactly one flight list. Further outcomes
// require fresh hellos to avoid repeating any (key, nonce) pair.
func recordFlights(id string) []flight {
	switch id {
	case "relay.listener":
		return []flight{{1, "create"}, {2, "registered"}, {2, "matched"},
			{2, "client_hello"}, {1, "server_hello"}, {1, "ping"}, {2, "pong"}}
	case "relay.dialer":
		return []flight{{1, "join"}, {2, "registered"}, {1, "client_hello"},
			{2, "server_hello"}, {2, "ping"}, {1, "pong"}}
	case "relay.refusal":
		return []flight{{1, "join"}, {2, "refused"}}
	case "relay.reusable":
		return []flight{{1, "listen"}, {2, "listening"}, {2, "client_hello"},
			{1, "server_hello"}}
	}
	return nil
}

func (v *recordVector) exercise(
	t testing.TB, hello helloVector, capture bool,
) {
	t.Helper()
	a := require.New(t)
	hello.replay(t, false)
	access := hello.policy(t)
	p := hello.attempt(t, access)
	candidate, err := p.finish(decodeHex(t, hello.Expected["server_hello_hex"]))
	a.NoError(err)
	defer candidate.discard()
	// Test-only server reconstruction after replaying both check points.
	serverKeys := *candidate.client.keys
	waiting := awaitRegister{server: &provisional{keys: &serverKeys, id: candidate.client.id}}
	defer waiting.discard()
	wire := new(recordCapture)
	client, err := takeRecords(candidate.client, true, wire)
	a.NoError(err)
	defer client.close()
	server, err := takeRecords(waiting.server, false, wire)
	a.NoError(err)
	defer server.close()
	frames := recordExamples(t)
	flights := recordFlights(v.ID)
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
		ad := recordAD(&tx.leg.keys.final, flight.direction, seq)
		a.NoError(tx.send(t.Context(), plain))
		a.Len(wire.frames, 1)
		point := recordPoint{
			Kind: flight.name, Direction: flight.direction, Sequence: seq,
			Plain: hex.EncodeToString(plain), AD: hex.EncodeToString(ad),
			Nonce: hex.EncodeToString(nonce[:]), Wire: hex.EncodeToString(wire.frames[0]),
		}
		if capture {
			v.Expected = append(v.Expected, point)
		} else {
			a.Equal(v.Expected[i], point)
			wire.frames[0] = decodeHex(t, v.Expected[i].Wire)
		}
		got, err := rx.receive(t.Context())
		a.NoError(err)
		a.Equal(plain, got)
		if i == 1 && flight.name != "refused" {
			applied(t, client)
			applied(t, server)
		}
	}
}

func TestRecordVectors(t *testing.T) {
	a := require.New(t)
	hellos := load[helloVector](t, "hellos", nil)
	a.Len(hellos, 2)
	ids := []string{"relay.listener", "relay.dialer", "relay.refusal", "relay.reusable"}
	cases := load(t, "records", func() []recordVector {
		out := make([]recordVector, len(ids))
		for i, id := range ids {
			v := &out[i]
			v.ID = id
			h := hellos[i%2]
			if i < 2 {
				v.Input.Source = h.ID
			} else {
				h = captureHello(t, i%2 == 1)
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
