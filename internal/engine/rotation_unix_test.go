//go:build kamune_v3_integration && (linux || darwin)

package engine

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRotationProcessExit(t *testing.T) {
	a := require.New(t)
	old, next := []byte("before"), []byte("after")
	const stopped = 42
	if args := flag.Args(); len(args) == 3 && args[0] == "rotate" {
		f, err := InspectFile(args[2])
		a.NoError(err)
		o, err := f.Open(old)
		a.NoError(err)
		_, err = f.rotate(t.Context(), &o, old, next, func(f *File) (*rotationStage, error) {
			st, err := stageRotation(f)
			if err != nil {
				return nil, err
			}
			publish := st.publish
			st.publish = func() (bool, error) {
				if args[1] == "published" {
					ok, err := publish()
					a.NoError(err)
					a.True(ok)
				}
				os.Exit(stopped)
				return false, nil
			}
			return st, nil
		})
		t.Fatalf("missed crash point: %v", err)
	}
	exe, err := os.Executable()
	a.NoError(err)
	for _, step := range []string{"staged", "published"} {
		path := filepath.Join(t.TempDir(), "db")
		id, err := createStore(path, old)
		a.NoError(err)
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestRotationProcessExit$", "--", "rotate", step, path)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		a.ErrorAs(err, &exit, "%s", out)
		a.Equal(stopped, exit.ExitCode(), "%s", out)
		current, wrong := old, next
		if step == "published" {
			current, wrong = next, old
		}
		_, err = TestReopen(path, wrong)
		a.ErrorIs(err, ErrWrongPassphrase)
		fresh, err := TestReopen(path, current)
		a.NoError(err)
		a.Equal(id, fresh.Key.Identity())
		a.NoError(fresh.Close())
	}
}

func TestRotationRejectsLeafChange(t *testing.T) {
	for _, target := range []string{"original", "staged"} {
		a := require.New(t)
		f, o, old := rotationOwner(t)
		path := testFile(f.path)
		var replaced string
		_, err := f.rotate(t.Context(), &o, old, []byte("next"), func(f *File) (*rotationStage, error) {
			st, err := stageRotation(f)
			if err != nil {
				return nil, err
			}
			publish := st.publish
			st.publish = func() (bool, error) {
				replaced = path
				if target == "staged" {
					replaced = filepath.Join(filepath.Dir(path), st.file.Name())
				}
				a.NoError(os.Rename(replaced, replaced+".held"))
				a.NoError(os.WriteFile(replaced, []byte("untouched"), 0600))
				return publish()
			}
			return st, nil
		})
		a.ErrorIs(err, ErrChanged)
		raw, err := os.ReadFile(replaced)
		a.NoError(err)
		a.Equal("untouched", string(raw))
	}
}
