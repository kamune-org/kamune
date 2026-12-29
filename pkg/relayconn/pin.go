package relayconn

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// ErrInvalidCertFingerprint indicates a malformed SHA-256 digest.
var ErrInvalidCertFingerprint = errors.New(
	"certificate fingerprint must be a SHA-256 digest",
)

// CertFingerprint returns the SHA-256 fingerprint of a DER-encoded
// certificate, such as tls.Certificate.Certificate[0] or
// x509.Certificate.Raw, as 64 lowercase hex digits. It is the digest that
// "openssl x509 -noout -fingerprint -sha256" prints, without the colons.
func CertFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// ParseCertFingerprint parses a SHA-256 certificate fingerprint written
// as 64 hex digits in either case, optionally separated by colons as
// openssl prints them. Surrounding spaces are ignored.
func ParseCertFingerprint(s string) ([]byte, error) {
	s = strings.ReplaceAll(strings.TrimSpace(s), ":", "")
	fp, err := hex.DecodeString(s)
	if err != nil || len(fp) != sha256.Size {
		return nil, ErrInvalidCertFingerprint
	}
	return fp, nil
}
