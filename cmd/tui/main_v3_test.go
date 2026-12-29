//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestV3TerminalExecutable(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy")
	a.NoError(os.WriteFile(path, []byte("old database"), 0600))
	binary := filepath.Join(dir, "tui.exe")
	out, err := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".").CombinedOutput()
	a.NoError(err, string(out))
	t.Setenv("KAMUNE_DB_PATH", path)
	t.Setenv("KAMUNE_DB_PASSPHRASE", "legacy password")
	t.Setenv("KAMUNE_V3_RELAY_ENDPOINT", "")
	t.Setenv("KAMUNE_V3_RELAY_KEY_FILE", "")
	t.Setenv("KAMUNE_V3_RELAY_ACCESS", "")
	out, err = exec.CommandContext(t.Context(), binary, "-mode", "incognito").CombinedOutput()
	a.Error(err)
	a.Contains(string(out), "KAMUNE_V3_RELAY_ACCESS")
	t.Setenv("KAMUNE_V3_RELAY_ACCESS", "public")
	for _, args := range [][]string{
		{"-mode", "reopen"},
		{"-mode", "create", "-db", path},
		{"-mode", "incognito", "-no-passphrase"},
	} {
		out, err = exec.CommandContext(t.Context(), binary, args...).CombinedOutput()
		a.Error(err)
		a.NotContains(string(out), "Database passphrase")
		a.NotContains(string(out), "legacy password")
		a.Contains(string(out), "v3")
	}
	got, err := os.ReadFile(path)
	a.NoError(err)
	a.Equal("old database", string(got))
}
