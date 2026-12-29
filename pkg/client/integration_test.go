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
)

func newClient(t *testing.T, keys V3Keychain) *V3Client {
	t.Helper()
	a := require.New(t)
	c, err := NewV3(t.Context(), Terminal, relayconn.PublicV3Relay(), keys)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(c.Close()) })
	return c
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

func TestV3ClientStorageBoundary(t *testing.T) {
	a := require.New(t)
	fresh := storageBoundary(t)
	got, err := fresh.Pinned(t.Context(), [16]byte{1})
	a.NoError(err)
	a.Zero(got)
}
