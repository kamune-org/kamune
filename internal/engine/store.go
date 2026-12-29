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

// RFC006 §6.4. Never repair, convert or adopt an existing foreign store.
const (
	storeBucket = "kamune/store/3"
	// Schema, identity format, identity suite, local layout revision.
	storeFormat = "\x03\x01\x01\x05"
	overhead    = 24 + 16 // XChaCha20-Poly1305 nonce and tag
)

var (
	ErrFormat     = errors.New("expected a complete Kamune v3 identity store")
	ErrIdentity   = errors.New("inconsistent v3 signing keys")
	ErrPassphrase = errors.New("v3 storage requires a nonempty passphrase")
)

// createStore never adopts an existing file, including an empty one.
// A failed initialization leaves the file in place for explicit recovery.
func createStore(path string, pass []byte) (attest.PublicIdentity, error) {
	var bound fileBinding
	err := createBound(path, pass, &bound)
	if err != nil {
		return attest.PublicIdentity{}, err
	}
	return bound.state.identity, nil
}

// Capture the exact committed image and file before releasing the
// initializing writer. A later open must verify both before promotion.
func createBound(path string, pass []byte, bound *fileBinding) error {
	if len(pass) == 0 {
		return ErrPassphrase
	}
	loc, err := pinLocation(path, true)
	if err != nil {
		return err
	}
	var file *os.File
	db, err := bolt.Open(loc.path, 0600, &bolt.Options{
		Timeout: 5 * time.Second,
		MaxSize: bootstrapLimit,
		OpenFile: func(string, int, os.FileMode) (*os.File, error) {
			file, err = loc.open(true)
			return file, err
		},
	})
	if err != nil {
		return errors.Join(err, loc.close())
	}
	err = db.Update(func(tx *bolt.Tx) error {
		id, err := initialize(tx, pass)
		if err != nil {
			return err
		}
		b := tx.Bucket([]byte(storeBucket))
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

// readStore validates the complete local identity in a read-only snapshot.
// It never grants permission to reopen path for writing.
func readStore(path string, pass []byte) (attest.PublicIdentity, error) {
	var id attest.PublicIdentity
	if len(pass) == 0 {
		return id, ErrPassphrase
	}
	loc, err := pinLocation(path, false)
	if err != nil {
		return id, err
	}
	f, err := loc.open(false)
	if err == nil {
		id, err = readFile(f, pass)
	}
	if err = errors.Join(err, loc.close()); err != nil {
		return attest.PublicIdentity{}, err
	}
	return id, nil
}

// readFile takes ownership of f.
func readFile(f *os.File, pass []byte) (attest.PublicIdentity, error) {
	db, err := openReader(f)
	if err != nil {
		return attest.PublicIdentity{}, err
	}
	state, err := inspect(db, pass)
	if err = errors.Join(err, db.Close()); err != nil {
		return attest.PublicIdentity{}, err
	}
	return state.identity, nil
}

// Check the handle before handing it to bbolt, which attempts to
// initialize even a read-only zero-length file.
func openReader(f *os.File) (*bolt.DB, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 ||
		info.Size() > bootstrapLimit {
		return nil, errors.Join(ErrFormat, err, f.Close())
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

// The storage bootstrap has fixed costs and lengths. No stored input selects
// another KDF, a legacy wrapping or an unbound encryption mode.
type storeHeader struct {
	id, salt []byte
}

func (h storeHeader) wrapCipher(pass []byte) (*enigma.Enigma, error) {
	key := argon2.IDKey(pass, h.salt, 3, 64*1024, 4, 32)
	defer clear(key)
	return enigma.NewEnigma(key, h.id, []byte(storeBucket+"/wrap"))
}

func (h storeHeader) dataCipher(secret []byte) (*enigma.Enigma, error) {
	return enigma.NewEnigma(secret, h.id, []byte(storeBucket+"/data"))
}

// Bind both private records to the complete local public identity.
// valueAD v1 length-frames the purpose. All following fields are fixed.
func (h storeHeader) ad(key string, identity []byte) []byte {
	ad := valueAD([][]byte{[]byte(storeBucket)}, []byte(key))
	ad = append(ad, storeFormat...)
	ad = append(ad, h.id...)
	ad = append(ad, h.salt...)
	return append(ad, identity...)
}

func initialize(tx *bolt.Tx, pass []byte) (attest.PublicIdentity, error) {
	var zero attest.PublicIdentity
	ed := randomBytes(ed25519.SeedSize)
	defer clear(ed)
	ml := randomBytes(mldsa.PrivateKeySize)
	defer clear(ml)
	key, err := peercred.FromSeeds(ed, ml)
	if err != nil {
		return zero, errors.Join(ErrIdentity, err)
	}
	defer key.Close()
	id := key.Identity()
	snapshot := storeSnapshot{
		id: randomBytes(32), ed: ed, ml: ml,
		ledger: peerstate.NewLedger(id), services: servicepin.New(),
		client: new(clientData),
	}
	if err := snapshot.write(tx, pass); err != nil {
		return zero, err
	}
	return id, nil
}

// Creation and rotation use the same writer. Each new file gets its
// own salt and data key. Only rotation preserves the keychain account.
type storeSnapshot struct {
	ledger     *peerstate.Ledger
	client     *clientData
	services   servicepin.Book
	pins       pinTable
	id, ed, ml []byte
}

func (d storeSnapshot) write(tx *bolt.Tx, pass []byte) error {
	b, err := tx.CreateBucket([]byte(storeBucket))
	if err != nil {
		return err
	}
	h := storeHeader{id: d.id, salt: randomBytes(32)}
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
		"format":   []byte(storeFormat),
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
	p := pinCipher{cipher: data, ad: h.pinAD(wire)}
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
func storeLayout(tx *bolt.Tx) (*bolt.Bucket, error) {
	root := tx.Cursor()
	name, _ := root.First()
	if string(name) != storeBucket {
		return nil, ErrFormat
	}
	if extra, _ := root.Next(); extra != nil {
		return nil, ErrFormat
	}
	b := tx.Bucket(name)
	if b == nil || string(b.Get([]byte("format"))) != storeFormat {
		return nil, ErrFormat
	}
	size := len(b.Get([]byte("pins")))
	if !validPinSize(size) {
		return nil, ErrFormat
	}
	peers := len(b.Get([]byte("peers")))
	count := (size - overhead - 1) / entrySize
	if !peerstate.ValidSize(peers-overhead, count) {
		return nil, ErrFormat
	}
	services := len(b.Get([]byte("services")))
	if !servicepin.ValidSize(services - overhead) {
		return nil, ErrFormat
	}
	client := len(b.Get([]byte("client")))
	if client <= overhead || client > overhead+clientLimit {
		return nil, ErrFormat
	}
	sizes := map[string]int{
		"client": client,
		"format": len(storeFormat), "id": 32, "salt": 32,
		"wrapped":  32 + overhead,
		"identity": attest.PublicIdentitySize + overhead,
		"ed25519":  ed25519.SeedSize + overhead,
		"mldsa65":  mldsa.PrivateKeySize + overhead,
		"pins":     size,
		"peers":    peers,
		"services": services,
	}
	err := b.ForEach(func(k, v []byte) error {
		size, ok := sizes[string(k)]
		if !ok || len(v) != size {
			return ErrFormat
		}
		delete(sizes, string(k))
		return nil
	})
	if err != nil || len(sizes) != 0 {
		return nil, ErrFormat
	}
	return b, nil
}

type storeSecrets struct {
	client   clientData
	services servicepin.Book
	ledger   *peerstate.Ledger
	key      peercred.Key
	pins     pinCipher
	image    [32]byte
}

func (s *storeSecrets) discard() {
	s.client.discard()
	s.services = servicepin.Book{}
	s.ledger.Discard()
	s.ledger = nil
	s.key.Close()
	s.pins = pinCipher{}
	s.image = [32]byte{}
}

func validate(tx *bolt.Tx, pass []byte) (storeSecrets, error) {
	var zero storeSecrets
	b, err := storeLayout(tx)
	if err != nil {
		return zero, err
	}
	h := storeHeader{id: b.Get([]byte("id")), salt: b.Get([]byte("salt"))}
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
		return zero, ErrIdentity
	}
	id, err := attest.ParsePublicIdentity(wire)
	if err != nil {
		return zero, err
	}
	ed, err := open("ed25519", wire)
	if err != nil {
		return zero, ErrIdentity
	}
	defer clear(ed)
	ml, err := open("mldsa65", wire)
	if err != nil {
		return zero, ErrIdentity
	}
	defer clear(ml)
	key, err := peercred.FromSeeds(ed, ml)
	if err != nil {
		return zero, errors.Join(ErrIdentity, err)
	}
	if key.Identity() != id {
		key.Close()
		return zero, ErrIdentity
	}
	pins := pinCipher{cipher: data, ad: h.pinAD(wire)}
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
	return storeSecrets{
		client: client,
		key:    key, pins: pins, ledger: ledger,
		services: services, image: storeImage(b),
	}, nil
}
