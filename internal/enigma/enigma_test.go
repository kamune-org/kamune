package enigma_test

import (
	"crypto/rand"
	mathrand "math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/enigma"
)

const benchSizePool = 1_000

func TestChaCha20Poly1305(t *testing.T) {
	var (
		a      = require.New(t)
		secret = []byte(rand.Text())
		salt   = []byte(rand.Text())
		info   = []byte(rand.Text())
		msg    = []byte(rand.Text())
	)

	cipher, err := enigma.NewEnigma(secret, salt, info)
	a.NoError(err)
	a.NotNil(cipher)

	encrypted := cipher.EncryptWithAD(msg, info)
	a.NotNil(encrypted)
	a.NotEqual(msg, encrypted)

	decrypted, err := cipher.DecryptWithAD(encrypted, info)
	a.NoError(err)
	a.NotNil(decrypted)
	a.Equal(msg, decrypted)

	secondEncryption := cipher.EncryptWithAD(msg, info)
	a.NotEqual(msg, secondEncryption)
}

func TestAssociatedData(t *testing.T) {
	a := require.New(t)
	cipher, err := enigma.NewEnigma(
		[]byte(rand.Text()), []byte(rand.Text()), []byte(rand.Text()),
	)
	a.NoError(err)
	msg := []byte("bound")
	ad := []byte("peers/key")
	sealed := cipher.EncryptWithAD(msg, ad)

	cases := []struct {
		name string
		ad   []byte
		ok   bool
	}{
		{"same ad", ad, true},
		{"other ad", []byte("peers/other"), false},
		{"no ad", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			got, err := cipher.DecryptWithAD(sealed, tc.ad)
			if !tc.ok {
				a.Error(err)
				return
			}
			a.NoError(err)
			a.Equal(msg, got)
		})
	}

	_, err = cipher.DecryptWithAD(sealed[:1], ad)
	a.ErrorIs(err, enigma.ErrInvalidCiphertext)
}

func BenchmarkEnigma_NewEnigma(b *testing.B) {
	var (
		secret = []byte(rand.Text())
		salt   = []byte(rand.Text())
		info   = []byte(rand.Text())
	)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, _ = enigma.NewEnigma(secret, salt, info)
	}
}

func BenchmarkEnigma_Encrypt(b *testing.B) {
	var (
		secret = []byte(rand.Text())
		salt   = []byte(rand.Text())
		info   = []byte(rand.Text())
	)
	messages := make([][]byte, benchSizePool)
	for i := range messages {
		messages[i] = []byte(rand.Text())
	}
	cipher, _ := enigma.NewEnigma(secret, salt, info)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = cipher.EncryptWithAD(messages[mathrand.IntN(benchSizePool)], info)
	}
}

func BenchmarkEnigma_Decrypt(b *testing.B) {
	var (
		secret = []byte(rand.Text())
		salt   = []byte(rand.Text())
		info   = []byte(rand.Text())
	)
	cipher, _ := enigma.NewEnigma(secret, salt, info)
	messages := make([][]byte, benchSizePool)
	for i := range messages {
		messages[i] = cipher.EncryptWithAD([]byte(rand.Text()), info)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, _ = cipher.DecryptWithAD(messages[mathrand.IntN(benchSizePool)], info)
	}
}
