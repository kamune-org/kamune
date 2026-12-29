//go:build kamune_v3_integration && (darwin || linux || windows)

package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/peercred"
	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/storage"
)

func newClient(t *testing.T, keys V3Keychain) *V3Client {
	t.Helper()
	a := require.New(t)
	c, err := NewV3(t.Context(), Terminal, relayconn.V3TestClient{}, keys)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(c.Close()) })
	return c
}

func TestV3ClientStorageBoundary(t *testing.T) {
	a := require.New(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	legacy := filepath.Join(home, ".config", "kamune", "db")
	db, err := storage.OpenStorage(storage.WithDBPath(legacy), storage.WithNoPassphrase(), storage.WithCreateDB(true))
	a.NoError(err)
	a.NoError(db.Close())
	if os.PathSeparator != '\\' {
		a.NoError(os.Chmod(legacy, 0640))
	}
	before, err := os.ReadFile(legacy)
	a.NoError(err)
	stat, err := os.Stat(legacy)
	a.NoError(err)
	c := newClient(t, V3Keychain{
		Get: func(string, string) (string, error) { t.Fatal("keychain lookup"); return "", nil },
		Set: func(string, string, string) error { t.Fatal("keychain write"); return nil },
	})
	t.Setenv("KAMUNE_DB_PATH", legacy)
	for _, path := range []string{"", legacy} {
		for _, mode := range []V3Mode{V3Reopen, V3Create} {
			_, err := c.Select(V3StorageRequest{Mode: mode, Path: path})
			a.Error(err)
		}
	}
	// A method call on this injected backend would panic.
	_, err = c.Select(V3StorageRequest{Backend: struct{ engine.Store }{}, Mode: V3Incognito})
	a.ErrorIs(err, ErrV3Backend)
	s, err := c.Select(V3StorageRequest{Mode: V3Incognito})
	a.NoError(err)
	a.Empty(s.Path())
	first, err := s.Unlock(nil)
	a.NoError(err)
	s, err = c.Select(V3StorageRequest{Mode: V3Incognito})
	a.NoError(err)
	second, err := s.Unlock(nil)
	a.NoError(err)
	a.NotEqual(first.Identity(), second.Identity())
	a.ErrorIs(c.Remember(second, []byte("pass")), ErrV3Selection)
	t.Setenv("KAMUNE_DB_PATH", "")
	_, err = c.Select(V3StorageRequest{Mode: V3Reopen})
	a.ErrorIs(err, os.ErrNotExist)
	a.Same(second, c.Active())
	s, err = c.Select(V3StorageRequest{Mode: V3Create})
	a.NoError(err)
	a.Equal(filepath.Join(home, ".config", "kamune-v3", "db"), s.Path())
	_, err = s.Unlock(nil)
	a.ErrorIs(err, ErrV3Passphrase)
	a.NoDirExists(filepath.Dir(s.Path()))
	fresh, err := s.Unlock([]byte("synthetic"))
	a.NoError(err)
	a.NotEqual(second.Identity(), fresh.Identity())
	got, err := fresh.Pinned(t.Context(), [16]byte{1})
	a.NoError(err)
	a.Zero(got)
	after, err := os.ReadFile(legacy)
	a.NoError(err)
	a.Equal(before, after)
	now, err := os.Stat(legacy)
	a.NoError(err)
	a.Equal(stat.Mode(), now.Mode())
	a.Equal(stat.ModTime(), now.ModTime())
}

func TestV3ClientSwitch(t *testing.T) {
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	var account, saved string
	c := newClient(t, V3Keychain{
		Get: func(service, key string) (string, error) {
			a.Equal("kamune-v3", service)
			a.Equal(account, key)
			return saved, nil
		},
		Set: func(service, key, pass string) error {
			a.Equal("kamune-v3", service)
			a.Regexp("^[0-9a-f]{64}$", key)
			account, saved = key, pass
			return nil
		},
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "one")
	other := filepath.Join(dir, "two")
	pass := []byte("synthetic")
	t.Setenv("KAMUNE_DB_PATH", path)
	s, err := c.Select(V3StorageRequest{Mode: V3Create})
	a.NoError(err)
	t.Setenv("KAMUNE_DB_PATH", other)
	first, err := s.Unlock(pass)
	a.NoError(err)
	a.NoError(c.Remember(first, pass))
	a.Equal(string(pass), saved)
	_, err = c.Selection(s.ID())
	a.ErrorIs(err, ErrV3Selection)
	s, err = c.Select(V3StorageRequest{Mode: V3Create})
	a.NoError(err)
	a.Equal(other, s.Path())
	_, err = c.Select(V3StorageRequest{Mode: V3Create, Path: path})
	a.ErrorIs(err, os.ErrExist)
	_, err = s.Unlock(pass)
	a.ErrorIs(err, ErrV3Selection)
	_, err = os.Lstat(other)
	a.ErrorIs(err, os.ErrNotExist)
	a.Same(first, c.Active())
	s, err = c.Select(V3StorageRequest{Mode: V3Reopen, Path: path})
	a.NoError(err)
	_, err = s.Unlock([]byte("wrong"))
	a.ErrorIs(err, ErrV3Unlock)
	a.Same(first, c.Active())
	remote, err := peercred.Generate()
	a.NoError(err)
	defer remote.Close()
	done := make(chan error, 1)
	go func() {
		done <- first.Prompts().Verify(ctx, peerpin.Contact{4}, first.Identity(), remote.Identity(), true, false)
	}()
	q, err := first.Prompts().Next(ctx)
	a.NoError(err)
	reopened, err := s.UnlockSaved()
	a.NoError(err)
	a.Equal(first.Identity(), reopened.Identity())
	a.NotSame(first.Prompts(), reopened.Prompts())
	a.Error(<-done)
	a.Error(first.Prompts().Answer(q.ID, true))
	a.Error(reopened.Prompts().Answer(q.ID, true))
	_, err = first.ForContact([16]byte{4})
	a.ErrorIs(err, engine.ErrV3Closed)
	s, err = c.Select(V3StorageRequest{Mode: V3Create, Path: other})
	a.NoError(err)
	second, err := s.Unlock(pass)
	a.NoError(err)
	a.NotEqual(reopened.Identity(), second.Identity())
	s, err = c.Select(V3StorageRequest{Mode: V3Reopen, Path: path})
	a.NoError(err)
	_, err = s.Unlock([]byte("wrong"))
	a.ErrorIs(err, ErrV3Unlock)
	a.Same(second, c.Active())
	current, err := s.UnlockSaved()
	a.NoError(err)
	a.Equal(first.Identity(), current.Identity())
	a.NoError(c.Close())
	_, err = c.Select(V3StorageRequest{Mode: V3Incognito})
	a.ErrorIs(err, ErrV3Selection)
}

func TestV3ClientExclusiveCreation(t *testing.T) {
	a := require.New(t)
	c := newClient(t, V3Keychain{})
	path := filepath.Join(t.TempDir(), "db")
	s, err := c.Select(V3StorageRequest{Mode: V3Create, Path: path})
	a.NoError(err)
	a.NoError(os.WriteFile(path, []byte("occupied"), 0600))
	_, err = s.Unlock([]byte("synthetic"))
	a.ErrorIs(err, os.ErrExist)
	b, err := os.ReadFile(path)
	a.NoError(err)
	a.Equal("occupied", string(b))
	a.Nil(c.Active())
}

func TestV3KeychainFailureLeavesStoreOpen(t *testing.T) {
	a := require.New(t)
	calls := 0
	c := newClient(t, V3Keychain{
		Set: func(string, string, string) error { calls++; return os.ErrPermission },
		Get: func(string, string) (string, error) { return "wrong", nil },
	})
	path := filepath.Join(t.TempDir(), "saved")
	s, err := c.Select(V3StorageRequest{Mode: V3Create, Path: path})
	a.NoError(err)
	_, err = c.Submit(s.ID(), nil, true, false)
	a.ErrorIs(err, ErrV3Request)
	ready, err := c.Submit(s.ID(), []byte("synthetic"), false, true)
	a.NoError(err)
	a.False(ready.Saved)
	a.Equal(1, calls)
	p := c.Active()
	a.NotNil(p)
	again, err := c.Select(V3StorageRequest{Mode: V3Reopen, Path: path})
	a.NoError(err)
	_, err = c.Submit(again.ID(), nil, true, false)
	a.ErrorIs(err, ErrV3Unlock)
	a.Same(p, c.Active())
	a.Equal(1, calls)
	got, err := c.Submit(again.ID(), []byte("synthetic"), false, false)
	a.NoError(err)
	a.NotEqual(ready.ProfileID, got.ProfileID)
	a.Equal(ready.OwnFingerprint, got.OwnFingerprint)
	a.Equal(1, calls)
}

func TestV3ClientRotationKeychain(t *testing.T) {
	a := require.New(t)
	var saves, deletes int
	var account string
	c := newClient(t, V3Keychain{
		Set: func(s, key, pass string) error {
			a.Equal(v3KeychainService, s)
			a.NotEmpty(key)
			a.Equal("first", pass)
			account = key
			saves++
			return os.ErrPermission
		},
		Delete: func(s, key string) error {
			a.Equal(v3KeychainService, s)
			a.Equal(account, key)
			deletes++
			return os.ErrPermission
		},
	})
	path := filepath.Join(t.TempDir(), "db")
	choice, err := c.Select(V3StorageRequest{Mode: V3Create, Path: path})
	a.NoError(err)
	info, err := c.Submit(choice.ID(), []byte("old"), false, false)
	a.NoError(err)
	pending, err := c.Select(V3StorageRequest{Mode: V3Reopen, Path: path})
	a.NoError(err)
	_, err = c.ChangePassphrase(info.ProfileID, []byte("wrong"), []byte("first"), true)
	a.ErrorIs(err, ErrV3Unlock)
	a.Zero(saves)
	a.Zero(deletes)
	p := c.Active()
	result, err := c.ChangePassphrase(info.ProfileID, []byte("old"), []byte("first"), true)
	if os.PathSeparator == '\\' && errors.Is(err, engine.ErrV3Reopen) {
		a.Zero(saves)
		a.Zero(deletes)
		return
	}
	a.NoError(err)
	a.Equal(V3Rotation{Changed: true, Keychain: "failed"}, result)
	a.Same(p, c.Active())
	_, err = pending.Unlock([]byte("first"))
	a.ErrorIs(err, ErrV3Selection)
	result, err = c.ChangePassphrase(info.ProfileID, []byte("first"), []byte("second"), false)
	a.NoError(err)
	a.Equal(V3Rotation{Changed: true, Keychain: "failed"}, result)
	a.Equal(1, saves)
	a.Equal(1, deletes)
	reopen, err := c.Select(V3StorageRequest{Mode: V3Reopen, Path: path})
	a.NoError(err)
	fresh, err := reopen.Unlock([]byte("second"))
	a.NoError(err)
	a.Equal(p.Identity(), fresh.Identity())
	inc, err := c.Select(V3StorageRequest{Mode: V3Incognito})
	a.NoError(err)
	active, err := c.Submit(inc.ID(), nil, false, false)
	a.NoError(err)
	_, err = c.ChangePassphrase(active.ProfileID, []byte("second"), []byte("third"), true)
	a.ErrorIs(err, ErrV3Selection)
}
