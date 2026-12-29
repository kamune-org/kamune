package engine

import (
	"errors"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
)

var ErrUnsupportedFormat = errors.New("database format is not supported")

// The legacy opener creates buckets, changes permissions and can upgrade
// a file. Detect even a partial v3 store before Bolt gets a writer.
func checkLegacyFormat(tx *bolt.Tx) error {
	if tx.Bucket([]byte(v3Bucket)) != nil {
		return ErrUnsupportedFormat
	}
	return nil
}

// The sidecar lock, when available, is already held. Bind only this
// open to the inspected file. A later rewrite needs fresh options.
func openLegacy(
	path string, opts bolt.Options, create bool,
) (*bolt.DB, *os.File, error) {
	var writer *os.File
	opts.OpenFile = func(path string, _ int, mode os.FileMode) (*os.File, error) {
		var err error
		writer, err = legacyWriter(path, mode, create, opts.Timeout)
		return writer, err
	}
	db, err := bolt.Open(path, 0600, &opts)
	if err != nil {
		return nil, nil, err
	}
	if err := db.View(checkLegacyFormat); err != nil {
		return nil, nil, errors.Join(err, db.Close())
	}
	return db, writer, nil
}

func legacyWriter(
	path string, mode os.FileMode, create bool, timeout time.Duration,
) (*os.File, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) && create {
		return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, mode)
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrUnsupportedFormat
	}
	source, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	// In particular, snapshot Windows file IDs from the open handle.
	info, err = source.Stat()
	if err != nil {
		return nil, errors.Join(err, source.Close())
	}
	closeReader := source.Close
	if info.Size() != 0 {
		reader, err := bolt.Open(path, mode, &bolt.Options{
			ReadOnly: true, Timeout: timeout,
			OpenFile: func(string, int, os.FileMode) (*os.File, error) {
				return source, nil
			},
		})
		if err != nil {
			return nil, err
		}
		if err := reader.View(checkLegacyFormat); err != nil {
			return nil, errors.Join(err, reader.Close())
		}
		closeReader = reader.Close
	}
	// Preserve empty-file initialization. Keep the inspected descriptor
	// until we have both handles, then let Bolt acquire its writer lock.
	writer, err := sameLegacyFile(path, info)
	if err = errors.Join(err, closeReader()); err != nil {
		if writer != nil {
			_ = writer.Close()
		}
		return nil, err
	}
	return writer, nil
}

func sameLegacyFile(path string, info os.FileInfo) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err == nil && (!os.SameFile(current, info) ||
		(current.Size() == 0) != (info.Size() == 0)) {
		err = ErrUnsupportedFormat
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}
