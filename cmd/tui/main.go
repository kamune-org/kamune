//go:build !kamune_v3_profile || kamune_v3_integration

package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"

	"github.com/kamune-org/kamune/pkg/relayconn"
)

func main() {
	if err := terminal(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func terminal() error {
	relay, err := relayconn.LocalV3Relay()
	if err != nil {
		return errors.New("check KAMUNE_V3_RELAY_ACCESS (public or private)")
	}
	defer relay.Access.Close()
	p := prompter{out: os.Stdout, readSecret: func() ([]byte, error) {
		return term.ReadPassword(int(os.Stdin.Fd()))
	}}
	err = runV3Terminal(context.Background(), os.Args[1:], p, os.Stdin, relay)
	if err != nil {
		return errors.New("could not run the v3 client\n" +
			"Use -mode incognito or -mode create|reopen -db PATH.\n" +
			"Only v3 databases can be reopened. Keep older databases separate.")
	}
	return nil
}
