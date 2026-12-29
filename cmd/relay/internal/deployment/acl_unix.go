//go:build unix && !darwin

package deployment

import "os"

// POSIX access ACLs bound all named user and group entries by the
// group mode mask, which must be zero on both directory and key.
func noACL(*os.File) bool { return true }
