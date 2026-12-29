//go:build kamune_v3_integration

package engine

import (
	"testing"
)

func TestCreate(path string, pass []byte) error {
	if !testing.Testing() {
		return ErrOwner
	}
	_, err := createStore(path, pass)
	return err
}

func TestReopen(path string, pass []byte) (Owner, error) {
	if !testing.Testing() {
		return Owner{}, ErrOwner
	}
	return newOwner(reopen(path, pass))
}

func TestMemory() (Owner, error) {
	if !testing.Testing() {
		return Owner{}, ErrOwner
	}
	return newOwner(newMemory())
}
