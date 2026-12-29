//go:build kamune_v3_integration && (darwin || linux)

package main

import "testing"

func protectKey(*testing.T, string) {}
