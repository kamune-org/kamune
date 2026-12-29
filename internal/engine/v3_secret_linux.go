//go:build !kamune_v3_profile || kamune_v3_integration

package engine

import "os"

func localSecret(*os.File) bool { return true }
