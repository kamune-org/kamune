package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Model replacement between the source check and linkat. Even a regular
// alias with identical bytes and exactly two links must fail before open.
func TestV3DarwinAliasSelection(t *testing.T) {
	a := require.New(t)
	dir := t.TempDir()
	d, err := os.Open(dir)
	a.NoError(err)
	defer d.Close()
	original := filepath.Join(dir, "original")
	replacement := filepath.Join(dir, "replacement")
	for _, p := range []string{original, replacement} {
		a.NoError(os.WriteFile(p, []byte("identical"), 0600))
	}
	f, err := os.Open(original)
	a.NoError(err)
	defer f.Close()
	st, err := v3Source(f)
	a.NoError(err)
	alias := filepath.Join(dir, "alias")
	a.NoError(os.Link(replacement, alias))
	w, err := openV3Alias(int(d.Fd()), "alias", original, st)
	a.ErrorIs(err, ErrV3Changed)
	a.Nil(w)
	a.NoError(os.Remove(alias))
	a.NoError(os.Symlink(original, alias))
	w, err = openV3Alias(int(d.Fd()), "alias", original, st)
	a.ErrorIs(err, ErrV3Changed)
	a.Nil(w)
	a.NoError(os.Remove(alias))

	// After linking the approved inode, a rename affects only the
	// public path. The private lookup must still select the original.
	a.NoError(os.Link(original, alias))
	a.NoError(os.Rename(original, original+".saved"))
	a.NoError(os.Rename(replacement, original))
	w, err = openV3Alias(int(d.Fd()), "alias", original, st)
	a.NoError(err)
	var got unix.Stat_t
	a.NoError(unix.Fstat(int(w.Fd()), &got))
	a.Equal(st.Dev, got.Dev)
	a.Equal(st.Ino, got.Ino)
	a.NoError(w.Close())
}
