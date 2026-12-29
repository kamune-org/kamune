package main

import (
	"errors"

	"github.com/zalando/go-keyring"

	"github.com/kamune-org/kamune/pkg/client"
)

func keys() client.Keychain {
	return client.Keychain{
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
