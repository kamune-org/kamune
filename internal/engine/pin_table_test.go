package engine

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/attest"
)

func syntheticPeer(t testing.TB, tag byte) attest.PublicIdentity {
	t.Helper()
	a := require.New(t)
	key, err := peercred.FromSeeds(bytes.Repeat([]byte{tag}, 32), bytes.Repeat([]byte{tag ^ 0x80}, 32))
	a.NoError(err)
	defer key.Close()
	return key.Identity()
}

func pinEntry(t testing.TB, ref byte, id attest.PublicIdentity) []byte {
	t.Helper()
	a := require.New(t)
	wire, err := id.MarshalBinary()
	a.NoError(err)
	row := bytes.Repeat([]byte{ref}, 16)
	row = binary.BigEndian.AppendUint64(row, 1)
	return append(row, wire...)
}

func TestPinLayout(t *testing.T) {
	a := require.New(t)
	a.Equal([]byte{3, 1, 1, 5}, []byte(storeFormat))
	a.Equal(2010, entrySize)
	for size := range 65536 {
		a.Equal(size >= 41 && size <= 64361 && (size-41)%2010 == 0, validPinSize(size))
	}
	a.False(validPinSize(-1))
	local := syntheticPeer(t, 1)
	one, two := syntheticPeer(t, 2), syntheticPeer(t, 3)
	data := bytes.Join([][]byte{{2}, pinEntry(t, 1, one), pinEntry(t, 255, two)}, nil)
	table, err := parsePins(data, local)
	a.NoError(err)
	clear(data)
	a.Len(table, 2)
	a.Equal(one, table[0].identity)
	a.Equal(two, table[1].identity)
	a.Equal(peerpin.Contact(bytes.Repeat([]byte{255}, 16)), table[1].contact)
	_, err = parsePins(append([]byte{33}, bytes.Repeat(pinEntry(t, 1, one), 33)...), local)
	a.ErrorIs(err, ErrPins)
}

func TestSealedPinRefusals(t *testing.T) {
	a := require.New(t)
	source := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	id, err := createStore(source, pass)
	a.NoError(err)
	file := testFile(source)
	db, err := bolt.Open(file, 0, &bolt.Options{ReadOnly: true})
	a.NoError(err)
	_, secrets, err := unlock(db, pass)
	a.NoError(err)
	defer secrets.discard()
	local, err := id.MarshalBinary()
	a.NoError(err)
	var expected []byte
	a.NoError(db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(storeBucket))
		expected = valueAD([][]byte{[]byte(storeBucket)}, []byte("pins"))
		expected = append(expected, 3, 1, 1, 5)
		expected = append(expected, b.Get([]byte("id"))...)
		expected = append(expected, b.Get([]byte("salt"))...)
		expected = append(expected, local...)
		expected = append(expected, 1)
		return nil
	}))
	a.NoError(db.Close())
	codec := secrets.pins
	a.Equal(expected, codec.ad)
	original, err := os.ReadFile(file)
	a.NoError(err)
	one, two := syntheticPeer(t, 10), syntheticPeer(t, 20)
	rows := func(first, second []byte) []byte {
		return bytes.Join([][]byte{{2}, first, second}, nil)
	}
	first, second := pinEntry(t, 1, one), pinEntry(t, 2, two)
	valid := rows(first, second)
	withByte := func(in []byte, at int, value byte) []byte {
		out := bytes.Clone(in)
		out[at] = value
		return out
	}
	test := func(name string, sealed []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "copy")
			copyFile := newFixture(t, path)
			a.NoError(os.WriteFile(copyFile, original, 0600))
			db, err := bolt.Open(copyFile, 0600, nil)
			a.NoError(err)
			a.NoError(db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket([]byte(storeBucket)).Put([]byte("pins"), sealed)
			}))
			a.NoError(db.Close())
			checkRefusal(t, path, pass, ErrPins)
		})
	}
	for name, plain := range map[string][]byte{
		"count too small":      withByte(valid, 0, 1),
		"count too large":      withByte(valid, 0, 3),
		"zero contact":         rows(pinEntry(t, 0, one), second),
		"out of order":         rows(second, first),
		"duplicate":            rows(first, pinEntry(t, 1, two)),
		"identity alias":       rows(first, pinEntry(t, 2, one)),
		"absent revision":      rows(first, withByte(second, 23, 0)),
		"self":                 rows(first, pinEntry(t, 2, id)),
		"invalid remote suite": rows(first, withByte(second, 25, 2)),
	} {
		test(name, codec.cipher.EncryptWithAD(plain, expected))
	}
	for name, at := range map[string]int{
		"purpose": 0, "store": len(expected) - len(local) - 65,
		"salt":  len(expected) - len(local) - 33,
		"local": len(expected) - 2, "table version": len(expected) - 1,
	} {
		ad := bytes.Clone(expected)
		ad[at] ^= 1
		test(name, codec.cipher.EncryptWithAD(valid, ad))
	}
	wrong := codec.cipher.EncryptWithAD(valid, expected)
	wrong[len(wrong)-1] ^= 1
	test("invalid tag", wrong)
}

func FuzzPinTable(f *testing.F) {
	local := syntheticPeer(f, 1)
	id := syntheticPeer(f, 2)
	f.Add([]byte{})
	f.Add([]byte{0})
	f.Add(append([]byte{1}, pinEntry(f, 1, id)...))
	f.Add(append([]byte{1}, pinEntry(f, 1, local)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		table, err := parsePins(data, local)
		if err != nil {
			return
		}
		a := require.New(t)
		a.LessOrEqual(len(table), 32)
		encoded := []byte{byte(len(table))}
		var last peerpin.Contact
		for _, pin := range table {
			a.Negative(bytes.Compare(last[:], pin.contact[:]))
			a.NotEqual(local, pin.identity)
			raw, err := pin.identity.MarshalBinary()
			a.NoError(err)
			encoded = append(encoded, pin.contact[:]...)
			encoded = binary.BigEndian.AppendUint64(encoded, pin.number)
			encoded = append(encoded, raw...)
			last = pin.contact
		}
		a.Equal(data, encoded)
	})
}
