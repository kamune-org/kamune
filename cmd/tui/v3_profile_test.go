//go:build kamune_v3_profile && !kamune_v3_integration

package main

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
)

func TestV3ProfileTerminal(t *testing.T) {
	a := require.New(t)
	binary := clienttest.ProfileBinary(t, "tui")
	daemon := clienttest.ProfileBinary(t, "daemon")
	old := clienttest.LegacyProfile(t)
	t.Setenv("KAMUNE_DB_PATH", old)
	t.Setenv("KAMUNE_DB_PASSPHRASE", "synthetic old password")
	for _, args := range [][]string{
		{}, {"-mode", "reopen"}, {"-mode", "create", "-db", old},
		{"-mode", "incognito", "-db", old}, {"-mode", "incognito", "-no-passphrase"},
	} {
		out, err := exec.CommandContext(t.Context(), binary, args...).CombinedOutput()
		a.Error(err)
		a.NotContains(string(out), "Database passphrase")
		a.NotContains(string(out), "Your fingerprint")
	}
	out, err := exec.CommandContext(t.Context(), binary, "-mode", "incognito").Output()
	a.NoError(err)
	a.Contains(string(out), "Your fingerprint")

	// Drive the same entry point with an injected terminal secret reader.
	// A pipe is never accepted as a passphrase by the executable.
	const pass = "synthetic terminal password"
	path := filepath.Join(t.TempDir(), "profile")
	open := func(mode string, answers ...string) string {
		t.Helper()
		var screen bytes.Buffer
		p := prompter{out: &screen, readSecret: func() ([]byte, error) {
			a.NotEmpty(answers)
			next := answers[0]
			answers = answers[1:]
			return []byte(next), nil
		}}
		a.NoError(runProfile(t.Context(), []string{"-mode", mode, "-db", path}, p))
		a.Empty(answers)
		a.NotContains(screen.String(), pass)
		_, fingerprint, found := strings.Cut(screen.String(), "Your fingerprint\n")
		a.True(found)
		return strings.TrimSpace(fingerprint)
	}
	first := open("create", pass, pass)
	p := clienttest.StartProfile(t, daemon)
	ready := p.Submit(p.Select("reopen", path), pass)
	a.Equal(first, ready.OwnFingerprint)
	p.Close()
	a.Equal(first, open("reopen", "incorrect", pass))
	cmd := exec.CommandContext(t.Context(), binary, "-mode", "reopen", "-db", path)
	cmd.Stdin = strings.NewReader(pass + "\n")
	a.Error(cmd.Run())
}
