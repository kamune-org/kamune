package main

import (
	"errors"
	"io"
)

const maxPassphraseAttempts = 3

var errNoPassphrase = errors.New("no passphrase chosen")

// prompter asks the user questions on the terminal before the UI starts.
type prompter struct {
	out io.Writer
	// readLine reads one line of visible input, without the line break.
	readLine func() (string, error)
	// readSecret reads one line of input without echoing it.
	readSecret func() ([]byte, error)
}
