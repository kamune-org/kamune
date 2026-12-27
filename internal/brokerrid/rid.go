// Package brokerrid implements the RFC010 §7.4 calculation shared by
// invitation and paired routes. Only the client knows the token. The
// caller must verify the selected broker and role before derivation.
package brokerrid

import (
	"crypto/hmac"
	"crypto/sha512"

	"github.com/kamune-org/kamune/internal/domain"
)

// Derive uses the entire token as the MAC key. The service ID follows
// the domain directly, with no entry length. A zero result is invalid.
func Derive(token *[32]byte, service [32]byte) ([32]byte, bool) {
	if token == nil || *token == [32]byte{} {
		return [32]byte{}, false
	}
	m := hmac.New(sha512.New, token[:])
	m.Write(domain.BrokerRID.Prefix())
	m.Write(service[:])
	sum := m.Sum(nil)
	defer clear(sum)
	rid := [32]byte(sum)
	return rid, rid != [32]byte{}
}
