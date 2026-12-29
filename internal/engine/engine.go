package engine

import (
	"crypto/rand"
	"errors"
)

var (
	// An incorrect passphrase and tampered key wrapping are indistinguishable.
	ErrWrongPassphrase = errors.New("wrong passphrase")
	// Rotation committed. A checked reopen with the new passphrase is required.
	ErrReopen = errors.New("could not reopen store")
)

func randomBytes(n int) []byte {
	src := make([]byte, n)
	_, _ = rand.Read(src)
	return src
}
