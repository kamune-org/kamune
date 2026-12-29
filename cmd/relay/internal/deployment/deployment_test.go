package deployment

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDeploymentRestart(t *testing.T) {
	a := require.New(t)
	parent := t.TempDir()
	path := filepath.Join(parent, "first")
	_, err := Load(path)
	a.ErrorIs(err, ErrState)
	a.NoDirExists(path)
	a.NoError(Init(path))
	first, err := Load(path)
	a.NoError(err)
	id := first.Relay().Identity()
	first.Close()
	a.Error(Init(path))
	again, err := Load(path)
	a.NoError(err)
	defer again.Close()
	a.Equal(id, again.Broker().Identity())
	a.Equal(id, again.Relay().Identity())
	second := filepath.Join(parent, "second")
	a.NoError(Init(second))
	d, err := Load(second)
	a.NoError(err)
	defer d.Close()
	a.NotEqual(id, d.Identity())
}

func TestRejectInterruptedAndInvalidDeployment(t *testing.T) {
	for _, kind := range []string{"absent", "staged", "short", "extra", "legacy", "ed", "ml", "public", "alias", "symlink", "permissions", "directory"} {
		t.Run(kind, func(t *testing.T) {
			a := require.New(t)
			path := filepath.Join(t.TempDir(), "relay")
			a.NoError(Init(path))
			name := filepath.Join(path, leaf)
			data, err := os.ReadFile(name)
			a.NoError(err)
			a.Len(data, size)
			switch kind {
			case "absent":
				a.NoError(os.Remove(name))
			case "staged":
				a.NoError(os.WriteFile(filepath.Join(path, stage), data, 0600))
			case "alias":
				a.NoError(os.Link(name, filepath.Join(path, "alias")))
			case "symlink":
				a.NoError(os.Rename(name, name+".other"))
				if err = os.Symlink(name+".other", name); err != nil && runtime.GOOS == "windows" {
					t.Skip("symlinks unavailable")
				}
				a.NoError(err)
			case "permissions", "directory":
				if runtime.GOOS == "windows" {
					t.Skip("POSIX modes")
				}
				if kind == "directory" {
					a.NoError(os.Chmod(path, 0750))
				} else {
					a.NoError(os.Chmod(name, 0644))
				}
			default:
				switch kind {
				case "short":
					data = data[:size-1]
				case "extra":
					data = append(data, 1)
				case "legacy":
					data[0] ^= 1
				case "ed":
					data[edEnd-1] ^= 1
				case "ml":
					data[mlEnd-1] ^= 1
				case "public":
					data[size-1] ^= 1
				}
				a.NoError(os.WriteFile(name, data, 0600))
			}
			_, err = Load(path)
			a.ErrorIs(err, ErrState)
			a.Error(Init(path))
		})
	}
}
