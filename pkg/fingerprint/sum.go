// Package fingerprint provides human-readable representations of identity
// keys: base64 fingerprints, hex with colon separators, emoji sequences and
// decimal numeric fingerprints, as well as pseudonyms, nicknames derived
// from a key.
//
// [EnglishV1] renders the draft v3 fingerprint digest defined in RFC006.
// For v2 key verification, compare [Numeric], which carries about 132.9
// bits. [Emoji] carries about 52.7 bits, too few on its own against an
// attacker who searches for a key with the same emojis, and [Pseudonym],
// about 29.6 bits, is no fingerprint at all.
package fingerprint

import (
	"crypto/sha256"
)

// Sum returns the SHA-256 hash of b encoded as a base64url fingerprint.
func Sum(b []byte) string {
	sum := sha256.Sum256(b)
	return Base64(sum[:])
}
