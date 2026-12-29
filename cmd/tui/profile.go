package main

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/kamune-org/kamune/pkg/client"
)

// The profile prompt takes an explicit action. A failed reopen never offers
// to initialize the path, and an empty answer never disables encryption.
func (p prompter) open(
	c *client.Client, request client.StorageRequest, given []byte,
) (*client.Profile, error) {
	s, err := c.Select(request)
	if err != nil {
		return nil, err
	}
	defer s.Cancel()
	if request.Mode == client.Incognito {
		return s.Unlock(nil)
	}
	if given != nil {
		return s.Unlock(given)
	}
	if _, err := fmt.Fprintf(p.out, "Database %q\n", s.Path()); err != nil {
		return nil, err
	}
	for range maxPassphraseAttempts {
		profile, err := p.unlock(s, request.Mode == client.Create)
		var message string
		switch {
		case errors.Is(err, client.ErrPassphrase):
			message = "Enter a nonempty passphrase."
		case errors.Is(err, client.ErrUnlock):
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
func (p prompter) secret(label string) ([]byte, error) {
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

func (p prompter) unlock(
	s *client.Selection, create bool,
) (*client.Profile, error) {
	pass, err := p.secret("Database passphrase: ")
	defer clear(pass)
	if err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		return nil, client.ErrPassphrase
	}
	if create {
		repeat, err := p.secret("Repeat passphrase: ")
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
