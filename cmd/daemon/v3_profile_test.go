//go:build kamune_v3_profile && !kamune_v3_integration

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/pkg/client"
)

func TestV3ProfileProcess(t *testing.T) {
	a := require.New(t)
	binary := clienttest.ProfileBinary(t, "daemon")
	old := clienttest.LegacyProfile(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("KAMUNE_DB_PATH", old)
	t.Setenv("KAMUNE_DB_PASSPHRASE", "synthetic old password")
	p := clienttest.StartProfile(t, binary)
	type args = clienttest.Params
	reject := func(name string, params args, code string) {
		t.Helper()
		var e struct{ Code string }
		p.Command(name, params, "error", &e)
		a.Equal(code, e.Code)
	}
	for _, path := range []string{old, ""} {
		reject("open_storage", args{"path": path, "mode": "reopen"}, "storage_open_failed")
		reject("open_storage", args{"path": path, "mode": "create"}, "storage_exists")
	}
	path := filepath.Join(home, "profile")
	const pass = "synthetic new password"
	wrong := func(id, password, code string) {
		t.Helper()
		reject("submit_passphrase", args{"selection_id": id, "passphrase": password,
			"use_keychain": false, "save_to_keychain": false}, code)
	}
	reject("open_storage", args{"path": path, "mode": "reopen"}, "storage_missing")
	aborted := p.Select("create", path)
	id := p.Select("create", path)
	wrong(aborted, pass, "stale_selection")
	wrong(id, "", "passphrase_required")
	_, err := os.Stat(path)
	a.ErrorIs(err, os.ErrNotExist)
	first := p.Submit(id, pass)
	wrong(id, pass, "stale_selection")
	for _, name := range []string{"open_chat", "verify_response", "begin_invitation", "get_contacts", "start_server"} {
		reject(name, args{}, "unknown_command")
	}
	id = p.Select("reopen", path)
	wrong(id, "wrong", "wrong_passphrase")
	same := p.Submit(id, pass)
	a.NotEqual(first.ProfileID, same.ProfileID)
	a.Equal(first.OwnFingerprint, same.OwnFingerprint)
	var incognito client.V3Ready
	p.Command("open_storage", args{"path": "", "mode": "incognito"}, "ready", &incognito)
	a.NotEqual(first.OwnFingerprint, incognito.OwnFingerprint)
	p.Close()
	t.Setenv("KAMUNE_DB_PATH", path)
	p = clienttest.StartProfile(t, binary)
	again := p.Submit(p.Select("reopen", ""), pass)
	a.Equal(first.OwnFingerprint, again.OwnFingerprint)
	p.Close()
}
