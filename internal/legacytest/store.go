// Package legacytest supplies foreign databases for storage refusal tests.
package legacytest

import (
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

// These are the buckets of two disposable v2 stores from the retired
// NewBoltDB writer. Both were reopened and read with that writer. Keep
// the original wrapped metadata but let bbolt choose native page sizes.
//
//go:embed testdata/v2-empty.json
var empty []byte

//go:embed testdata/v2-password.json
var password []byte

func WithoutPassphrase(t testing.TB, path string) {
	t.Helper()
	create(t, path, empty)
}

func WithPassphrase(t testing.TB, path string) {
	t.Helper()
	create(t, path, password)
}

func create(t testing.TB, path string, data []byte) {
	t.Helper()
	a := require.New(t)
	var buckets map[string]map[string][]byte
	a.NoError(json.Unmarshal(data, &buckets))
	a.NotEmpty(buckets["kamune-store"]["wrapped-key"])
	a.NoError(os.MkdirAll(filepath.Dir(path), 0700))
	db, err := bolt.Open(path, 0600, &bolt.Options{
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			return os.OpenFile(name, flags|os.O_CREATE|os.O_EXCL, mode)
		},
	})
	a.NoError(err)
	defer func() { a.NoError(db.Close()) }()
	a.NoError(db.Update(func(tx *bolt.Tx) error {
		for name, values := range buckets {
			b, err := tx.CreateBucket([]byte(name))
			if err != nil {
				return err
			}
			for key, value := range values {
				if err := b.Put([]byte(key), value); err != nil {
					return err
				}
			}
		}
		return nil
	}))
}
