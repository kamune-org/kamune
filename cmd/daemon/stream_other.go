//go:build !unix

package main

import "os"

func processStream(f *os.File) (*os.File, error) { return f, nil }
