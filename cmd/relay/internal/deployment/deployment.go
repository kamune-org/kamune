// Package deployment owns the single persistent signing identity for
// both service roles. Its parent directory must be operator-controlled.
package deployment

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/pkg/attest"
)

const (
	leaf  = "deployment.v3"
	stage = ".deployment.new"
	magic = "KAMUNE-DEPLOYMENT\x01"
	edEnd = len(magic) + ed25519.SeedSize
	mlEnd = edEnd + mldsa.PrivateKeySize
	size  = mlEnd + attest.PublicIdentitySize
)

var ErrState = errors.New("missing, insecure or invalid deployment identity")

// Init requires a fresh directory, even when an earlier attempt failed.
// A crash may leave incomplete state. Never treat it as permission to
// retry generation, repair an identity or import an old key.
func Init(path string) error {
	path = filepath.Clean(path)
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	if err := makePrivate(path); err != nil {
		return err
	}
	dir, err := checkedOpen(path, true)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	tmp := filepath.Join(path, stage)
	f, err := createKey(tmp)
	if err != nil {
		return err
	}
	if !private(f, false) {
		_ = f.Close()
		return ErrState
	}
	err = generate(f)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return publish(dir, tmp, filepath.Join(path, leaf))
}

func generate(f *os.File) error {
	var buf [size]byte
	defer clear(buf[:])
	copy(buf[:], magic)
	ed, ml := buf[len(magic):edEnd], buf[edEnd:mlEnd]
	if _, err := rand.Read(ed); err != nil {
		return err
	}
	if _, err := rand.Read(ml); err != nil {
		return err
	}
	d, err := peercred.DeploymentFromSeeds(ed, ml)
	if err != nil {
		return err
	}
	defer d.Close()
	id, err := d.Identity().MarshalBinary()
	if err != nil {
		return err
	}
	copy(buf[mlEnd:], id)
	_, err = f.Write(buf[:])
	return err
}

func checkedOpen(path string, dir bool) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil || info.IsDir() != dir ||
		!dir && (!info.Mode().IsRegular() || info.Size() != int64(size)) {
		return nil, ErrState
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrState
	}
	held, err := f.Stat()
	if err != nil || !os.SameFile(info, held) || !private(f, dir) {
		_ = f.Close()
		return nil, ErrState
	}
	return f, nil
}

// Load is read-only. Re-derive and compare the complete canonical
// identity before returning either signing capability.
func Load(path string) (peercred.Deployment, error) {
	var zero peercred.Deployment
	path = filepath.Clean(path)
	dir, err := checkedOpen(path, true)
	if err != nil {
		return zero, err
	}
	defer func() { _ = dir.Close() }()
	_, err = os.Lstat(filepath.Join(path, stage))
	if !errors.Is(err, os.ErrNotExist) {
		return zero, ErrState
	}
	f, err := checkedOpen(filepath.Join(path, leaf), false)
	if err != nil {
		return zero, err
	}
	defer func() { _ = f.Close() }()
	var buf [size + 1]byte
	defer clear(buf[:])
	n, err := io.ReadFull(f, buf[:])
	if n != size || !errors.Is(err, io.ErrUnexpectedEOF) ||
		string(buf[:len(magic)]) != magic {
		return zero, ErrState
	}
	d, err := peercred.DeploymentFromSeeds(buf[len(magic):edEnd], buf[edEnd:mlEnd])
	if err != nil {
		return zero, ErrState
	}
	id, err := d.Identity().MarshalBinary()
	if err != nil || !bytes.Equal(id, buf[mlEnd:size]) {
		d.Close()
		return zero, ErrState
	}
	return d, nil
}
