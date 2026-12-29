//go:build kamune_v3_profile && !kamune_v3_integration

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"

	"github.com/kamune-org/kamune/pkg/client"
)

func main() {
	p := prompter{out: os.Stdout, readSecret: func() ([]byte, error) {
		return term.ReadPassword(int(os.Stdin.Fd()))
	}}
	if err := runProfile(context.Background(), os.Args[1:], p); err != nil {
		fmt.Fprintln(os.Stderr, "Could not open the selected v3 profile.")
		os.Exit(1)
	}
}

func runProfile(ctx context.Context, args []string, p prompter) (err error) {
	flags := flag.NewFlagSet("tui", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	mode := flags.String("mode", "", "create, reopen or incognito")
	path := flags.String("db", "", "v3 database path")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return client.ErrV3Request
	}
	c, err := client.NewV3Offline(ctx, client.Terminal, client.V3Keychain{})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, c.Close()) }()
	request := client.V3StorageRequest{Mode: client.V3Mode(*mode), Path: *path}
	if _, err := fmt.Fprintln(p.out, "Offline v3 profile check"); err != nil {
		return err
	}
	if request.Mode == client.V3Create {
		if _, err := fmt.Fprintln(p.out, "Create a fresh v3 database."); err != nil {
			return err
		}
	}
	profile, err := p.openV3(c, request, nil)
	if err != nil {
		return err
	}
	r, err := profile.Ready()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(p.out, "Your fingerprint\n"+r.OwnFingerprint)
	return err
}
