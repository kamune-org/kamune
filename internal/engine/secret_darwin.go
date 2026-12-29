//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import (
	"os"

	"golang.org/x/sys/unix"
)

func localSecret(f *os.File) bool {
	var fs unix.Statfs_t
	return unix.Fstatfs(int(f.Fd()), &fs) == nil &&
		fs.Flags&(unix.MNT_LOCAL|unix.MNT_IGNORE_OWNERSHIP) == unix.MNT_LOCAL
}
