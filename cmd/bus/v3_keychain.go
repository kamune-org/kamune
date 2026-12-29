//go:build kamune_v3_integration || kamune_v3_profile

package main

import (
	"errors"

	"github.com/zalando/go-keyring"

	"github.com/kamune-org/kamune/pkg/client"
)

func v3Keys() client.V3Keychain {
	return client.V3Keychain{
		Get: keyring.Get, Set: keyring.Set,
		Delete: func(service, account string) error {
			err := keyring.Delete(service, account)
			if errors.Is(err, keyring.ErrNotFound) {
				return nil
			}
			return err
		},
	}
}
