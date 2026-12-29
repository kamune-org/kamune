//go:build darwin || linux || windows

package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/servicepin"
)

func TestV3SealedServices(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	empty := readV3Leaf(t, s, "services")
	a.Len(empty, 45)
	key := serviceKeyV3(t, "wss://deployment.example:443/a%20b")
	ref := servicepin.Installation(bytes.Repeat([]byte{0x5a}, 16))
	pin := syntheticV3Peer(t, 17)
	serviceEditV3(t, s, serviceReadV3(t, s, ref, key), servicepin.Enroll, pin)
	sealed := readV3Leaf(t, s, "services")
	a.Len(sealed, 40+5+2010+2+len(key.String())+16)
	local, err := s.key.Identity().MarshalBinary()
	a.NoError(err)
	// Construct the complete expected binding without the storage helper.
	ad := valueAD([][]byte{[]byte(v3Bucket)}, []byte("services"))
	layout := len(ad)
	ad = append(ad, 3, 1, 1, 5)
	ad = append(ad, readV3Leaf(t, s, "id")...)
	ad = append(ad, readV3Leaf(t, s, "salt")...)
	ad = append(ad, local...)
	ad = append(ad, 1)
	cipher := s.pins.cipher
	initial, err := cipher.DecryptWithAD(empty, ad)
	a.NoError(err)
	a.Equal([]byte{1, 0, 0, 0, 0}, initial)
	raw, err := cipher.DecryptWithAD(sealed, ad)
	a.NoError(err)
	defer clear(raw)
	wire, err := pin.MarshalBinary()
	a.NoError(err)
	a.Equal([]byte{1, 0, 1, 0, 1}, raw[:5])
	a.Equal(ref[:], raw[5:21])
	a.Equal(wire, raw[29:2015])
	a.Equal([]byte(key.String()), raw[2017:len(raw)-16])
	a.Equal(ref[:], raw[len(raw)-16:])
	a.NoError(s.Close())
	disk, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	for _, want := range [][]byte{ref[:], wire, local, []byte(key.String())} {
		a.False(bytes.Contains(disk, want))
	}
	reject := func(name string, data []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "copy")
			file := newV3Fixture(t, path)
			a.NoError(os.WriteFile(file, disk, 0600))
			db, err := bolt.Open(file, 0600, nil)
			a.NoError(err)
			a.NoError(db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket([]byte(v3Bucket)).Put([]byte("services"), data)
			}))
			a.NoError(db.Close())
			checkV3Refusal(t, path, pass, ErrV3Services)
		})
	}
	bad := bytes.Clone(sealed)
	bad[len(bad)-1] ^= 1
	reject("tag", bad)
	for name, i := range map[string]int{
		"purpose": 0, "layout": layout + 3, "store": layout + 4, "salt": layout + 36,
		"local": len(ad) - 2, "version": len(ad) - 1,
	} {
		other := bytes.Clone(ad)
		other[i] ^= 1
		reject(name, cipher.EncryptWithAD(raw, other))
	}
	// Authenticated bytes can still have invalid table semantics.
	for name, damage := range map[string]func([]byte){
		"unknown version":     func(p []byte) { p[0]++ },
		"zero revision":       func(p []byte) { clear(p[21:29]) },
		"legacy identity":     func(p []byte) { p[29] = 2 },
		"noncanonical key":    func(p []byte) { p[2017] = 'W' },
		"foreign association": func(p []byte) { p[len(p)-1]++ },
	} {
		malformed := bytes.Clone(raw)
		damage(malformed)
		reject(name, cipher.EncryptWithAD(malformed, ad))
	}
}
