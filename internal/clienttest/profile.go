//go:build kamune_v3_profile && !kamune_v3_integration

package clienttest

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/client"
	"github.com/kamune-org/kamune/pkg/storage"
)

// Build the actual program. In particular, testing.Testing is false.
func ProfileBinary(t *testing.T, module string) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), module+".exe")
	cmd := exec.CommandContext(t.Context(), "go", "build",
		"-tags", "kamune_v3_profile", "-o", binary, ".")
	cmd.Dir = filepath.Join("..", module)
	out, err := cmd.CombinedOutput()
	require.New(t).NoError(err, string(out))
	return binary
}

// Use a real encrypted legacy database. Every client must refuse it
// without changing the file or relaxing its permissions.
func LegacyProfile(t *testing.T) string {
	t.Helper()
	a := require.New(t)
	path := filepath.Join(t.TempDir(), "legacy")
	db, err := storage.OpenStorage(
		storage.WithDBPath(path), storage.WithCreateDB(true),
		storage.WithPassphraseHandler(func() ([]byte, error) {
			return []byte("synthetic old password"), nil
		}),
	)
	a.NoError(err)
	a.NoError(db.Close())
	if os.PathSeparator != '\\' {
		a.NoError(os.Chmod(path, 0640))
	}
	f, err := os.Open(path)
	a.NoError(err)
	before, err := f.Stat()
	a.NoError(f.Close())
	a.NoError(err)
	data, err := os.ReadFile(path)
	a.NoError(err)
	t.Cleanup(func() {
		current, err := os.Stat(path)
		a.NoError(err)
		a.True(os.SameFile(before, current))
		a.Equal(before.Mode(), current.Mode())
		a.Equal(before.ModTime(), current.ModTime())
		now, err := os.ReadFile(path)
		a.NoError(err)
		a.Equal(data, now)
	})
	return path
}

type ProfileProcess struct {
	t      *testing.T
	cmd    *exec.Cmd
	in     io.WriteCloser
	enc    *json.Encoder
	dec    *json.Decoder
	waited bool
}

func StartProfile(t *testing.T, binary string) *ProfileProcess {
	t.Helper()
	a := require.New(t)
	ctx, stop := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(stop)
	cmd := exec.CommandContext(ctx, binary)
	in, err := cmd.StdinPipe()
	a.NoError(err)
	out, err := cmd.StdoutPipe()
	a.NoError(err)
	a.NoError(cmd.Start())
	p := &ProfileProcess{t: t, cmd: cmd, in: in,
		enc: json.NewEncoder(in), dec: json.NewDecoder(out)}
	t.Cleanup(func() {
		if !p.waited {
			stop()
			_ = cmd.Wait()
		}
	})
	return p
}

type Params = map[string]any

func (p *ProfileProcess) Command(cmd string, args any, event string, dst any) {
	p.t.Helper()
	a := require.New(p.t)
	a.NoError(p.enc.Encode(Params{
		"type": "cmd", "id": "op", "cmd": cmd, "params": args,
	}))
	var r struct {
		Type, ID, Evt string
		Data          json.RawMessage
	}
	a.NoError(p.dec.Decode(&r))
	a.Equal("evt", r.Type)
	a.Equal("op", r.ID)
	a.Equal(event, r.Evt)
	if dst != nil {
		a.NoError(json.Unmarshal(r.Data, dst))
	}
}

func (p *ProfileProcess) Select(mode, path string) string {
	p.t.Helper()
	var selection struct {
		ID string `json:"selection_id"`
	}
	p.Command("open_storage", Params{"mode": mode, "path": path},
		"response", &selection)
	require.New(p.t).NotEmpty(selection.ID)
	return selection.ID
}

func (p *ProfileProcess) Submit(id, pass string) client.V3Ready {
	p.t.Helper()
	var ready client.V3Ready
	p.Command("submit_passphrase", Params{"selection_id": id, "passphrase": pass,
		"use_keychain": false, "save_to_keychain": false}, "ready", &ready)
	a := require.New(p.t)
	a.NotEmpty(ready.ProfileID)
	a.NotEmpty(ready.OwnFingerprint)
	return ready
}

func (p *ProfileProcess) Close() {
	p.t.Helper()
	p.Command("shutdown", Params{}, "response", nil)
	a := require.New(p.t)
	a.NoError(p.in.Close())
	a.ErrorIs(p.dec.Decode(new(any)), io.EOF)
	err := p.cmd.Wait()
	p.waited = true
	a.NoError(err)
}
