package relayleg

import (
	"bytes"
	"testing"
)

// Reuse the recorded client secret only in this test. A single fuzz
// target covers both fixed sizes, both modes and both receiving roles.
func FuzzV3Hellos(f *testing.F) {
	cases := loadV3[v3HelloVector](f, "hellos", nil)
	d := deploymentV3(f)
	for i, v := range cases {
		f.Add(byte(2*i), hexV3(f, v.Expected["client_hello_hex"]))
		f.Add(byte(2*i+1), hexV3(f, v.Expected["server_hello_hex"]))
	}
	f.Add(byte(0), []byte{})
	f.Add(byte(3), []byte{'K', 'R', 2, 4, 1})
	f.Fuzz(func(t *testing.T, which byte, raw []byte) {
		v := cases[(which>>1)&1]
		access := v.policy(t)
		if which&1 == 0 {
			waiting, s, err := answerV3(access, d.Relay(), raw)
			defer waiting.discard()
			if err != nil {
				if s != nil || waiting.server != nil {
					t.Fatal("failed hello produced a reply or provisional state")
				}
				return
			}
			if len(raw) != 1286 || len(s) != 6581 || waiting.server == nil ||
				raw[5] != s[5] || !bytes.Equal(raw[:5], []byte{'K', 'R', 3, 3, 1}) {
				t.Fatal("invalid successful exchange")
			}
			return
		}
		p := v.attempt(t, access)
		candidate, err := p.finish(raw)
		defer candidate.discard()
		if p.pending.key != nil || p.pending.mix != nil {
			t.Fatal("attempt retained private state")
		}
		if err != nil {
			if candidate.client != nil {
				t.Fatal("failed response produced a candidate")
			}
			return
		}
		if len(raw) != 6581 || candidate.client == nil ||
			!bytes.Equal(raw[:5], []byte{'K', 'R', 3, 4, 1}) {
			t.Fatal("invalid successful response")
		}
	})
}

func FuzzV3Record(f *testing.F) {
	hellos := loadV3[v3HelloVector](f, "hellos", nil)
	records := loadV3[recordVectorV3](f, "records", nil)
	hello := hellos[0]
	attempt := hello.attempt(f, hello.policy(f))
	client, err := attempt.finish(hexV3(f, hello.Expected["server_hello_hex"]))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(client.discard)
	valid := hexV3(f, records[0].Expected[0].Wire)
	plain := hexV3(f, records[0].Expected[0].Plain)
	f.Add(valid)
	f.Add([]byte{})
	f.Add(bytes.Clone(valid[:len(valid)-1]))
	f.Add(bytes.Repeat([]byte{1}, 97))
	f.Fuzz(func(t *testing.T, raw []byte) {
		keys := *client.client.keys
		wire := &captureV3{frames: [][]byte{raw}}
		r := v3Records{leg: &v3Leg{carrier: wire, keys: &keys, ceiling: 65535}}
		defer r.close()
		got, err := r.receive(t.Context())
		if err != nil {
			if bytes.Equal(raw, valid) {
				t.Fatal("frozen record rejected")
			}
			if got != nil || r.leg.keys != nil || r.leg.c2s != (v3Usage{}) || !wire.closed {
				t.Fatal("record rejection left plaintext, state or a live carrier")
			}
			return
		}
		if len(raw) < 17 || len(raw) > 96 || r.leg.c2s.seq != 1 || r.leg.registered {
			t.Fatal("record bypassed the provisional state")
		}
		if bytes.Equal(raw, valid) && !bytes.Equal(got, plain) {
			t.Fatal("record does not match frozen plaintext")
		}
	})
}
