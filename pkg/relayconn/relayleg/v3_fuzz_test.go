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
