//go:build kamune_v3_integration

// Command comparison supplies synthetic text to the offline client trial.
// No identities, profiles, verification requests or answers are involved.
package main

import (
	"crypto/rand"
	"encoding/json"
	shuffle "math/rand/v2"
	"os"

	"github.com/kamune-org/kamune/pkg/fingerprint"
)

type screen struct {
	Own  string `json:"own"`
	Peer string `json:"peer"`
}

func main() {
	var cases [][2]screen
	// Each block samples all four sentences. Shuffle the token and
	// direction independently per sentence before forming blocks.
	var order [4][]int
	for i := range order {
		order[i] = shuffle.Perm(16)
	}
	for block := range 16 {
		for sentence, options := range order {
			position := 8*sentence + options[block]%8
			direction := options[block] / 8
			// Each matching control has independent text.
			for _, different := range []bool{false, true} {
				var x, y [32]byte
				rand.Read(x[:])
				for {
					rand.Read(y[:])
					if x != y && x[position]+1 != y[position] {
						break
					}
				}
				changed := x
				if different {
					changed[position]++
				}
				a := screen{fingerprint.EnglishV1(x), fingerprint.EnglishV1(y)}
				b := screen{a.Peer, fingerprint.EnglishV1(changed)}
				if direction == 1 {
					a, b = b, a
				}
				cases = append(cases, [2]screen{a, b})
			}
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(cases); err != nil {
		panic(err)
	}
}
