package engine

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/argon2"

	"github.com/kamune-org/kamune/internal/enigma"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/servicepin"
	"github.com/kamune-org/kamune/pkg/attest"
)

// RFC006 §6.4 bootstrap prototype. Neither operation exposes a writable
// store. Keep separate from NewBoltDB and its v2 repair and upgrade paths.
const (
	v3Bucket = "kamune/store/3"
	// Schema, identity format, identity suite, local layout revision.
	v3Format   = "\x03\x01\x01\x05"
	v3Overhead = 24 + 16 // XChaCha20-Poly1305 nonce and tag
)

var (
	ErrV3Format     = errors.New("expected a complete Kamune v3 identity store")
	ErrV3Identity   = errors.New("inconsistent v3 signing keys")
	ErrV3Passphrase = errors.New("v3 storage requires a nonempty passphrase")
)

// createV3Store never adopts an existing file, including an empty one.
// A failed initialization leaves the file in place for explicit recovery.
func createV3Store(path string, pass []byte) (attest.PublicIdentity, error) {
	var bound v3FileBinding
	err := createV3Bound(path, pass, &bound)
	if err != nil {
		return attest.PublicIdentity{}, err
	}
	return bound.state.identity, nil
}

// Capture the exact committed image and file before releasing the
// initializing writer. A later open must verify both before promotion.
func createV3Bound(path string, pass []byte, bound *v3FileBinding) error {
	if len(pass) == 0 {
		return ErrV3Passphrase
	}
	loc, err := pinV3(path, true)
	if err != nil {
		return err
	}
	var file *os.File
	db, err := bolt.Open(loc.path, 0600, &bolt.Options{
		Timeout: 5 * time.Second,
		MaxSize: v3BootstrapLimit,
		OpenFile: func(string, int, os.FileMode) (*os.File, error) {
			file, err = loc.open(true)
			return file, err
		},
	})
	if err != nil {
		return errors.Join(err, loc.close())
	}
	err = db.Update(func(tx *bolt.Tx) error {
		id, err := initializeV3(tx, pass)
		if err != nil {
			return err
		}
		b := tx.Bucket([]byte(v3Bucket))
		bound.capture(b)
		bound.state.identity = id
		return nil
	})
	if err == nil {
		bound.info, err = file.Stat()
	}
	if err = errors.Join(err, db.Close()); err == nil {
		err = loc.sync()
	}
	return errors.Join(err, loc.close())
}

// readV3Store validates the complete local identity in a read-only snapshot.
// It never grants permission to reopen path for writing.
func readV3Store(path string, pass []byte) (attest.PublicIdentity, error) {
	var id attest.PublicIdentity
	if len(pass) == 0 {
		return id, ErrV3Passphrase
	}
	loc, err := pinV3(path, false)
	if err != nil {
		return id, err
	}
	f, err := loc.open(false)
	if err == nil {
		id, err = readV3File(f, pass)
	}
	if err = errors.Join(err, loc.close()); err != nil {
		return attest.PublicIdentity{}, err
	}
	return id, nil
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

func initializeV3(tx *bolt.Tx, pass []byte) (attest.PublicIdentity, error) {
	var zero attest.PublicIdentity
	ed := randomBytes(ed25519.SeedSize)
	defer clear(ed)
	ml := randomBytes(mldsa.PrivateKeySize)
	defer clear(ml)
	key, err := peercred.FromSeeds(ed, ml)
	if err != nil {
		return zero, errors.Join(ErrV3Identity, err)
	}
	defer key.Close()
	id := key.Identity()
	snapshot := v3Snapshot{
		id: randomBytes(32), ed: ed, ml: ml,
		ledger: peerstate.NewLedger(id), services: servicepin.New(),
		client: new(v3ClientData),
	}
	if err := snapshot.write(tx, pass); err != nil {
		return zero, err
	}
	return id, nil
}

// Creation and rotation use the same writer. Each new file gets its
// own salt and data key. Only rotation preserves the keychain account.
type v3Snapshot struct {
	ledger     *peerstate.Ledger
	client     *v3ClientData
	services   servicepin.Book
	pins       v3PinTable
	id, ed, ml []byte
}

func (d v3Snapshot) write(tx *bolt.Tx, pass []byte) error {
	b, err := tx.CreateBucket([]byte(v3Bucket))
	if err != nil {
		return err
	}
	h := v3Header{id: d.id, salt: randomBytes(32)}
	wrap, err := h.wrapCipher(pass)
	if err != nil {
		return err
	}
	secret := randomBytes(32)
	defer clear(secret)
	data, err := h.dataCipher(secret)
	if err != nil {
		return err
	}

	local := d.ledger.Local
	wire, err := local.MarshalBinary()
	if err != nil {
		return err
	}
	for key, value := range map[string][]byte{
		"format":   []byte(v3Format),
		"id":       h.id,
		"salt":     h.salt,
		"wrapped":  wrap.EncryptWithAD(secret, h.ad("wrapped", nil)),
		"identity": data.EncryptWithAD(wire, h.ad("identity", nil)),
		"ed25519":  data.EncryptWithAD(d.ed, h.ad("ed25519", wire)),
		"mldsa65":  data.EncryptWithAD(d.ml, h.ad("mldsa65", wire)),
	} {
		if err := b.Put([]byte(key), value); err != nil {
			return err
		}
	}
	p := v3PinCipher{cipher: data, ad: h.pinAD(wire)}
	if err := p.save(b, d.pins); err != nil {
		return err
	}
	if err := p.savePeers(b, d.ledger); err != nil {
		return err
	}
	if err := p.saveServices(b, local, d.services); err != nil {
		return err
	}
	raw, err := d.client.encode()
	if err != nil {
		return err
	}
	defer clear(raw)
	return p.saveClient(b, local, raw)
}

// Reject earlier layouts, nested buckets and invalid sizes before the
// passphrase KDF or writable promotion. Never infer a missing empty table.
func v3Layout(tx *bolt.Tx) (*bolt.Bucket, error) {
	root := tx.Cursor()
	name, _ := root.First()
	if string(name) != v3Bucket {
		return nil, ErrV3Format
	}
	if extra, _ := root.Next(); extra != nil {
		return nil, ErrV3Format
	}
	b := tx.Bucket(name)
	if b == nil || string(b.Get([]byte("format"))) != v3Format {
		return nil, ErrV3Format
	}
	size := len(b.Get([]byte("pins")))
	if !validV3PinSize(size) {
		return nil, ErrV3Format
	}
	peers := len(b.Get([]byte("peers")))
	count := (size - v3Overhead - 1) / v3EntrySize
	if !peerstate.ValidSize(peers-v3Overhead, count) {
		return nil, ErrV3Format
	}
	services := len(b.Get([]byte("services")))
	if !servicepin.ValidSize(services - v3Overhead) {
		return nil, ErrV3Format
	}
	client := len(b.Get([]byte("client")))
	if client <= v3Overhead || client > v3Overhead+v3ClientLimit {
		return nil, ErrV3Format
	}
	sizes := map[string]int{
		"client": client,
		"format": len(v3Format), "id": 32, "salt": 32,
		"wrapped":  32 + v3Overhead,
		"identity": attest.PublicIdentitySize + v3Overhead,
		"ed25519":  ed25519.SeedSize + v3Overhead,
		"mldsa65":  mldsa.PrivateKeySize + v3Overhead,
		"pins":     size,
		"peers":    peers,
		"services": services,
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
		return nil, ErrV3Format
	}
	return b, nil
}

type v3Secrets struct {
	client   v3ClientData
	services servicepin.Book
	ledger   *peerstate.Ledger
	key      peercred.Key
	pins     v3PinCipher
	image    [32]byte
}

func (s *v3Secrets) discard() {
	s.client.discard()
	s.services = servicepin.Book{}
	s.ledger.Discard()
	s.ledger = nil
	s.key.Close()
	s.pins = v3PinCipher{}
	s.image = [32]byte{}
}

func validateV3(tx *bolt.Tx, pass []byte) (v3Secrets, error) {
	var zero v3Secrets
	b, err := v3Layout(tx)
	if err != nil {
		return zero, err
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
	key, err := peercred.FromSeeds(ed, ml)
	if err != nil {
		return zero, errors.Join(ErrV3Identity, err)
	}
	if key.Identity() != id {
		key.Close()
		return zero, ErrV3Identity
	}
	pins := v3PinCipher{cipher: data, ad: h.pinAD(wire)}
	table, err := pins.load(b, id)
	if err != nil {
		key.Close()
		return zero, err
	}
	services, err := pins.loadServices(b, h.serviceAD(wire))
	if err != nil {
		key.Close()
		return zero, err
	}
	ledger, err := pins.loadPeers(b, id, table)
	if err != nil {
		key.Close()
		return zero, err
	}
	client, err := pins.loadClient(b, h.clientAD(wire), id)
	if err != nil {
		ledger.Discard()
		key.Close()
		return zero, err
	}
	return v3Secrets{
		client: client,
		key:    key, pins: pins, ledger: ledger,
		services: services, image: v3Image(b),
	}, nil
}
