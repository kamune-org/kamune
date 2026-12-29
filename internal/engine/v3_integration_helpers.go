//go:build kamune_v3_integration

package engine

import (
	"testing"
)

func V3TestCreate(path string, pass []byte) error {
	if !testing.Testing() {
		return ErrV3Owner
	}
	_, err := createV3Store(path, pass)
	return err
}

func V3TestReopen(path string, pass []byte) (V3Owner, error) {
	if !testing.Testing() {
		return V3Owner{}, ErrV3Owner
	}
	return newV3Owner(reopenV3(path, pass))
}

func V3TestMemory() (V3Owner, error) {
	if !testing.Testing() {
		return V3Owner{}, ErrV3Owner
	}
	return newV3Owner(newV3Memory())
}
