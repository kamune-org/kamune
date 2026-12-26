package engine

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/argon2"

	"github.com/kamune-org/kamune/internal/enigma"
	"github.com/kamune-org/kamune/pkg/attest"
)

// RFC006 §6.4 bootstrap prototype. Neither operation exposes a writable
// store. Keep separate from NewBoltDB and its v2 repair and upgrade paths.
const (
	v3Bucket   = "kamune/store/3"
	v3Format   = "\x03\x01\x01" // schema, identity format, identity suite
	v3Overhead = 24 + 16        // XChaCha20-Poly1305 nonce and tag
)

var (
	ErrV3Format     = errors.New("expected a complete Kamune v3 identity store")
	ErrV3Identity   = errors.New("inconsistent v3 signing keys")
	ErrV3Passphrase = errors.New("v3 prototype requires a passphrase")
)

// createV3Store never adopts an existing file, including an empty one.
// A failed initialization leaves the file in place for explicit recovery.
func createV3Store(path string, pass []byte) (attest.PublicIdentity, error) {
	var id attest.PublicIdentity
	if len(pass) == 0 {
		return id, ErrV3Passphrase
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{
		Timeout: 5 * time.Second,
		OpenFile: func(p string, _ int, mode os.FileMode) (*os.File, error) {
			return os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_RDWR, mode)
		},
	})
	if err != nil {
		return id, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		var err error
		id, err = initializeV3(tx, pass)
		return err
	})
	err = errors.Join(err, db.Close())
	if err == nil && runtime.GOOS != "windows" {
		dir, openErr := os.Open(filepath.Dir(path))
		if openErr != nil {
			return attest.PublicIdentity{}, openErr
		}
		err = errors.Join(dir.Sync(), dir.Close())
	}
	if err != nil {
		return attest.PublicIdentity{}, err
	}
	return id, nil
}

// readV3Store validates the complete local identity in a read-only snapshot.
// It never grants permission to reopen path for writing.
func readV3Store(path string, pass []byte) (attest.PublicIdentity, error) {
	var id attest.PublicIdentity
	if len(pass) == 0 {
		return id, ErrV3Passphrase
	}
	info, err := os.Stat(path)
	if err != nil {
		return id, err
	}
	if !info.Mode().IsRegular() {
		return id, ErrV3Format
	}
	f, err := openV3Input(path)
	if err != nil {
		return id, err
	}
	return readV3File(f, pass)
}

// readV3File takes ownership of f.
func readV3File(f *os.File, pass []byte) (attest.PublicIdentity, error) {
	db, err := openV3Reader(f)
	if err != nil {
		return attest.PublicIdentity{}, err
	}
	state, err := inspectV3(db, pass)
	if err = errors.Join(err, db.Close()); err != nil {
		return attest.PublicIdentity{}, err
	}
	return state.identity, nil
}

// Check the handle before handing it to bbolt, which attempts to
// initialize even a read-only zero-length file.
func openV3Reader(f *os.File) (*bolt.DB, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 ||
		info.Size() > v3BootstrapLimit {
		return nil, errors.Join(ErrV3Format, err, f.Close())
	}
	db, err := bolt.Open(f.Name(), 0, &bolt.Options{
		ReadOnly: true,
		Timeout:  5 * time.Second,
		OpenFile: func(string, int, os.FileMode) (*os.File, error) {
			return f, nil
		},
	})
	if err != nil {
		return nil, fmt.Errorf("read v3 store: %w", err)
	}
	return db, nil
}

// The v3 bootstrap has fixed costs and lengths. No stored input selects
// another KDF, a legacy wrapping or an unbound encryption mode.
type v3Header struct {
	id, salt []byte
}

func (h v3Header) wrapCipher(pass []byte) (*enigma.Enigma, error) {
	key := argon2.IDKey(pass, h.salt, 3, 64*1024, 4, 32)
	defer clear(key)
	return enigma.NewEnigma(key, h.id, []byte(v3Bucket+"/wrap"))
}

func (h v3Header) dataCipher(secret []byte) (*enigma.Enigma, error) {
	return enigma.NewEnigma(secret, h.id, []byte(v3Bucket+"/data"))
}

// Bind both private records to the complete local public identity.
// valueAD v1 length-frames the purpose. All following fields are fixed.
func (h v3Header) ad(key string, identity []byte) []byte {
	ad := valueAD([][]byte{[]byte(v3Bucket)}, []byte(key))
	ad = append(ad, v3Format...)
	ad = append(ad, h.id...)
	ad = append(ad, h.salt...)
	return append(ad, identity...)
}

func v3Public(ed, ml []byte) (attest.PublicIdentity, error) {
	if len(ed) != ed25519.SeedSize || len(ml) != mldsa.PrivateKeySize ||
		bytes.Equal(ed, ml) {
		return attest.PublicIdentity{}, ErrV3Identity
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), ml)
	if err != nil {
		return attest.PublicIdentity{}, fmt.Errorf("%w: %w", ErrV3Identity, err)
	}
	key := ed25519.NewKeyFromSeed(ed)
	defer clear(key)
	return attest.NewPublicIdentity(
		key.Public().(ed25519.PublicKey), sk.PublicKey().Bytes(),
	)
}

func initializeV3(tx *bolt.Tx, pass []byte) (attest.PublicIdentity, error) {
	var zero attest.PublicIdentity
	b, err := tx.CreateBucket([]byte(v3Bucket))
	if err != nil {
		return zero, err
	}
	h := v3Header{id: randomBytes(32), salt: randomBytes(32)}
	wrap, err := h.wrapCipher(pass)
	if err != nil {
		return zero, err
	}
	secret := randomBytes(32)
	defer clear(secret)
	data, err := h.dataCipher(secret)
	if err != nil {
		return zero, err
	}
	ed := randomBytes(ed25519.SeedSize)
	defer clear(ed)
	ml := randomBytes(mldsa.PrivateKeySize)
	defer clear(ml)
	id, err := v3Public(ed, ml)
	if err != nil {
		return zero, err
	}
	wire, err := id.MarshalBinary()
	if err != nil {
		return zero, err
	}
	for key, value := range map[string][]byte{
		"format":   []byte(v3Format),
		"id":       h.id,
		"salt":     h.salt,
		"wrapped":  wrap.EncryptWithAD(secret, h.ad("wrapped", nil)),
		"identity": data.EncryptWithAD(wire, h.ad("identity", nil)),
		"ed25519":  data.EncryptWithAD(ed, h.ad("ed25519", wire)),
		"mldsa65":  data.EncryptWithAD(ml, h.ad("mldsa65", wire)),
	} {
		if err := b.Put([]byte(key), value); err != nil {
			return zero, err
		}
	}
	return id, nil
}

func validateV3(tx *bolt.Tx, pass []byte) (attest.PublicIdentity, error) {
	var zero attest.PublicIdentity
	root := tx.Cursor()
	name, _ := root.First()
	if string(name) != v3Bucket {
		return zero, ErrV3Format
	}
	if extra, _ := root.Next(); extra != nil {
		return zero, ErrV3Format
	}
	b := tx.Bucket(name)
	if b == nil || string(b.Get([]byte("format"))) != v3Format {
		return zero, ErrV3Format
	}
	sizes := map[string]int{
		"format": len(v3Format), "id": 32, "salt": 32,
		"wrapped":  32 + v3Overhead,
		"identity": attest.PublicIdentitySize + v3Overhead,
		"ed25519":  ed25519.SeedSize + v3Overhead,
		"mldsa65":  mldsa.PrivateKeySize + v3Overhead,
	}
	err := b.ForEach(func(k, v []byte) error {
		size, ok := sizes[string(k)]
		if !ok || len(v) != size {
			return ErrV3Format
		}
		delete(sizes, string(k))
		return nil
	})
	if err != nil || len(sizes) != 0 {
		return zero, ErrV3Format
	}

	h := v3Header{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
	wrap, err := h.wrapCipher(pass)
	if err != nil {
		return zero, err
	}
	secret, err := wrap.DecryptWithAD(
		b.Get([]byte("wrapped")), h.ad("wrapped", nil),
	)
	if err != nil {
		return zero, ErrWrongPassphrase
	}
	defer clear(secret)
	data, err := h.dataCipher(secret)
	if err != nil {
		return zero, err
	}
	open := func(key string, wire []byte) ([]byte, error) {
		return data.DecryptWithAD(b.Get([]byte(key)), h.ad(key, wire))
	}
	wire, err := open("identity", nil)
	if err != nil {
		return zero, ErrV3Identity
	}
	id, err := attest.ParsePublicIdentity(wire)
	if err != nil {
		return zero, err
	}
	ed, err := open("ed25519", wire)
	if err != nil {
		return zero, ErrV3Identity
	}
	defer clear(ed)
	ml, err := open("mldsa65", wire)
	if err != nil {
		return zero, ErrV3Identity
	}
	defer clear(ml)
	derived, err := v3Public(ed, ml)
	if err != nil {
		return zero, err
	}
	if derived != id {
		return zero, ErrV3Identity
	}
	return id, nil
}
