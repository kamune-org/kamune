package relayleg

import (
	"bytes"
	"testing"
)

// Reuse the recorded client secret only in this test. A single fuzz
// target covers both fixed sizes, both modes and both receiving roles.
func FuzzHellos(f *testing.F) {
	cases := load[helloVector](f, "hellos", nil)
	d := deployment(f)
	for i, v := range cases {
		f.Add(byte(2*i), decodeHex(f, v.Expected["client_hello_hex"]))
		f.Add(byte(2*i+1), decodeHex(f, v.Expected["server_hello_hex"]))
	}
	f.Add(byte(0), []byte{})
	f.Add(byte(3), []byte{'K', 'R', 2, 4, 1})
	f.Fuzz(func(t *testing.T, which byte, raw []byte) {
		v := cases[(which>>1)&1]
		access := v.policy(t)
		if which&1 == 0 {
			waiting, s, err := answer(access, d.Relay(), raw)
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

func FuzzRecord(f *testing.F) {
	hellos := load[helloVector](f, "hellos", nil)
	records := load[recordVector](f, "records", nil)
	hello := hellos[0]
	attempt := hello.attempt(f, hello.policy(f))
	client, err := attempt.finish(decodeHex(f, hello.Expected["server_hello_hex"]))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(client.discard)
	valid := decodeHex(f, records[0].Expected[0].Wire)
	plain := decodeHex(f, records[0].Expected[0].Plain)
	f.Add(valid)
	f.Add([]byte{})
	f.Add(bytes.Clone(valid[:len(valid)-1]))
	f.Add(bytes.Repeat([]byte{1}, 97))
	f.Fuzz(func(t *testing.T, raw []byte) {
		keys := *client.client.keys
		wire := &recordCapture{frames: [][]byte{raw}}
		r := recordState{leg: &relayLeg{carrier: wire, keys: &keys, ceiling: 65535}}
		defer r.close()
		got, err := r.receive(t.Context())
		if err != nil {
			if bytes.Equal(raw, valid) {
				t.Fatal("frozen record rejected")
			}
			if got != nil || r.leg.keys != nil || r.leg.c2s != (keyUsage{}) || !wire.closed {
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
