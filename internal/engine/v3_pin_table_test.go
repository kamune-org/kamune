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

func syntheticV3Peer(t testing.TB, tag byte) attest.PublicIdentity {
	t.Helper()
	a := require.New(t)
	key, err := peercred.FromSeeds(bytes.Repeat([]byte{tag}, 32), bytes.Repeat([]byte{tag ^ 0x80}, 32))
	a.NoError(err)
	defer key.Close()
	return key.Identity()
}

func v3PinEntry(t testing.TB, ref byte, id attest.PublicIdentity) []byte {
	t.Helper()
	a := require.New(t)
	wire, err := id.MarshalBinary()
	a.NoError(err)
	row := bytes.Repeat([]byte{ref}, 16)
	row = binary.BigEndian.AppendUint64(row, 1)
	return append(row, wire...)
}

func TestV3PinLayout(t *testing.T) {
	a := require.New(t)
	a.Equal([]byte{3, 1, 1, 4}, []byte(v3Format))
	a.Equal(2010, v3EntrySize)
	for size := range 65536 {
		a.Equal(size >= 41 && size <= 64361 && (size-41)%2010 == 0, validV3PinSize(size))
	}
	a.False(validV3PinSize(-1))
	local := syntheticV3Peer(t, 1)
	one, two := syntheticV3Peer(t, 2), syntheticV3Peer(t, 3)
	data := bytes.Join([][]byte{{2}, v3PinEntry(t, 1, one), v3PinEntry(t, 255, two)}, nil)
	table, err := parseV3Pins(data, local)
	a.NoError(err)
	clear(data)
	a.Len(table, 2)
	a.Equal(one, table[0].identity)
	a.Equal(two, table[1].identity)
	a.Equal(peerpin.Contact(bytes.Repeat([]byte{255}, 16)), table[1].contact)
	_, err = parseV3Pins(append([]byte{33}, bytes.Repeat(v3PinEntry(t, 1, one), 33)...), local)
	a.ErrorIs(err, ErrV3Pins)
}

func TestV3SealedPinRefusals(t *testing.T) {
	a := require.New(t)
	source := filepath.Join(t.TempDir(), "db")
	pass := []byte("test")
	id, err := createV3Store(source, pass)
	a.NoError(err)
	file := testV3File(source)
	db, err := bolt.Open(file, 0, &bolt.Options{ReadOnly: true})
	a.NoError(err)
	_, secrets, err := unlockV3(db, pass)
	a.NoError(err)
	defer secrets.discard()
	local, err := id.MarshalBinary()
	a.NoError(err)
	var expected []byte
	a.NoError(db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(v3Bucket))
		expected = valueAD([][]byte{[]byte(v3Bucket)}, []byte("pins"))
		expected = append(expected, 3, 1, 1, 4)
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
	one, two := syntheticV3Peer(t, 10), syntheticV3Peer(t, 20)
	rows := func(first, second []byte) []byte {
		return bytes.Join([][]byte{{2}, first, second}, nil)
	}
	first, second := v3PinEntry(t, 1, one), v3PinEntry(t, 2, two)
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
			copyFile := newV3Fixture(t, path)
			a.NoError(os.WriteFile(copyFile, original, 0600))
			db, err := bolt.Open(copyFile, 0600, nil)
			a.NoError(err)
			a.NoError(db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket([]byte(v3Bucket)).Put([]byte("pins"), sealed)
			}))
			a.NoError(db.Close())
			checkV3Refusal(t, path, pass, ErrV3Pins)
		})
	}
	for name, plain := range map[string][]byte{
		"count too small":      withByte(valid, 0, 1),
		"count too large":      withByte(valid, 0, 3),
		"zero contact":         rows(v3PinEntry(t, 0, one), second),
		"out of order":         rows(second, first),
		"duplicate":            rows(first, v3PinEntry(t, 1, two)),
		"identity alias":       rows(first, v3PinEntry(t, 2, one)),
		"absent revision":      rows(first, withByte(second, 23, 0)),
		"unknown revision":     rows(first, withByte(second, 23, 2)),
		"revision high byte":   rows(first, withByte(second, 16, 1)),
		"self":                 rows(first, v3PinEntry(t, 2, id)),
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

func FuzzV3PinTable(f *testing.F) {
	local := syntheticV3Peer(f, 1)
	id := syntheticV3Peer(f, 2)
	f.Add([]byte{})
	f.Add([]byte{0})
	f.Add(append([]byte{1}, v3PinEntry(f, 1, id)...))
	f.Add(append([]byte{1}, v3PinEntry(f, 1, local)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		table, err := parseV3Pins(data, local)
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
			encoded = binary.BigEndian.AppendUint64(encoded, 1)
			encoded = append(encoded, raw...)
			last = pin.contact
		}
		a.Equal(data, encoded)
	})
}
