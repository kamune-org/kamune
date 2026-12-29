//go:build (!kamune_v3_profile || kamune_v3_integration) && (darwin || linux)

package engine

import (
	"os"

	"golang.org/x/sys/unix"
)

// OpenSecret checks the same open descriptor the caller reads.
// Reuse the store's owner, link, mode and ACL checks without acquiring
// writer rights, creating directories or interpreting the contents.
func OpenSecret(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrSameFileReopen
	}
	st, err := fileSource(f)
	if err != nil || st.Mode&07777 != 0400 && st.Mode&07777 != 0600 ||
		!localSecret(f) {
		_ = f.Close()
		return nil, ErrSameFileReopen
	}
	return f, nil
}
