// Package fingerprint renders Kamune peer and deployment fingerprints.
package fingerprint

import (
	_ "embed"
	"fmt"
	"strings"
)

// RFC007 assigns one byte per row and one word position per column.
// Keep this file immutable once published.
//
//go:embed english_v1.txt
var englishV1Table string

var englishV1Words = strings.Fields(englishV1Table)

// EnglishV1 renders a complete RFC006 peer or deployment fingerprint
// digest as four English sentences. The caller supplies the already
// domain-separated SHA-512/256 digest. This function performs no hashing.
func EnglishV1(digest [32]byte) string {
	word := func(row byte, column int) string {
		return englishV1Words[6*int(row)+column]
	}
	var text strings.Builder
	for i := 0; i < len(digest); i += 8 {
		if i > 0 {
			text.WriteByte('\n')
		}
		b := digest[i : i+8]
		fmt.Fprintf(&text, "%d %s %s %s %s %d %s %s.",
			int(b[0])+2, word(b[1], 0), word(b[2], 1),
			word(b[3], 2), word(b[4], 3),
			int(b[5])+2, word(b[6], 4), word(b[7], 5))
	}
	return text.String()
}
