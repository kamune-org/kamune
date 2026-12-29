//go:build kamune_v3_integration || kamune_v3_profile

package main

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/kamune-org/kamune/pkg/client"
)

// The v3 prompt takes an explicit action. A failed reopen never offers
// to initialize the path, and an empty answer never disables encryption.
func (p prompter) openV3(
	c *client.V3Client, request client.V3StorageRequest, given []byte,
) (*client.V3Profile, error) {
	s, err := c.Select(request)
	if err != nil {
		return nil, err
	}
	defer s.Cancel()
	if request.Mode == client.V3Incognito {
		return s.Unlock(nil)
	}
	if given != nil {
		return s.Unlock(given)
	}
	if _, err := fmt.Fprintf(p.out, "Database %q\n", s.Path()); err != nil {
		return nil, err
	}
	for range maxPassphraseAttempts {
		profile, err := p.unlockV3(s, request.Mode == client.V3Create)
		var message string
		switch {
		case errors.Is(err, client.ErrV3Passphrase):
			message = "Enter a nonempty passphrase."
		case errors.Is(err, client.ErrV3Unlock):
			message = "The passphrase did not unlock this database."
		case errors.Is(err, errNoPassphrase):
			message = "The passphrases do not match."
		default:
			return profile, err
		}
		if _, err = fmt.Fprintln(p.out, message); err != nil {
			return nil, err
		}
	}
	return nil, errNoPassphrase
}

// Never start a secret read if its prompt failed. A display failure
// after reading also invalidates the answer.
func (p prompter) secretV3(label string) ([]byte, error) {
	if _, err := fmt.Fprint(p.out, label); err != nil {
		return nil, err
	}
	pass, err := p.readSecret()
	_, displayErr := fmt.Fprintln(p.out)
	if err != nil || displayErr != nil {
		clear(pass)
		return nil, errors.Join(err, displayErr)
	}
	return pass, nil
}

func (p prompter) unlockV3(
	s *client.V3Selection, create bool,
) (*client.V3Profile, error) {
	pass, err := p.secretV3("Database passphrase: ")
	defer clear(pass)
	if err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		return nil, client.ErrV3Passphrase
	}
	if create {
		repeat, err := p.secretV3("Repeat passphrase: ")
		defer clear(repeat)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(pass, repeat) {
			return nil, errNoPassphrase
		}
	}
	return s.Unlock(pass)
}
