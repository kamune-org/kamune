package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/kamune-org/kamune/cmd/relay/internal/config"
	"github.com/kamune-org/kamune/cmd/relay/internal/deployment"
	"github.com/kamune-org/kamune/cmd/relay/run"
	"github.com/kamune-org/kamune/pkg/fingerprint"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

var (
	version = "dev"
)

func kamuneVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, dep := range bi.Deps {
		if dep.Path == "github.com/kamune-org/kamune" {
			return dep.Version
		}
	}
	return "unknown"
}

func main() {
	if err := command(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func command(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("relay", flag.ContinueOnError)
	// A mistyped flag or value might contain a secret.
	flags.SetOutput(io.Discard)
	path := flags.String("c", "", "config file (default "+config.EnvKey+")")
	versionFlag := flags.Bool("v", false, "print version")
	initFlag := flags.Bool("init", false, "create a fresh deployment and exit")
	show := flags.Bool("identity", false, "print fingerprint and pinned routes")
	public := flags.Bool("public-identity", false,
		"print the complete public deployment identity in Base64")
	generate := flags.Bool("generate-access-key", false,
		"print a new private relay access key")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		flags.SetOutput(out)
		flags.PrintDefaults()
		return nil
	}
	modes := 0
	for _, set := range []bool{*versionFlag, *initFlag, *show, *public, *generate} {
		if set {
			modes++
		}
	}
	if err != nil || modes > 1 || flags.NArg() != 0 {
		return errors.New("invalid relay command, see -help")
	}
	switch {
	case *versionFlag:
		_, err = fmt.Fprintf(out, "kamune-relay %s (kamune: %s)\n",
			version, kamuneVersion())
		return err
	case *generate:
		key, err := relayleg.GenerateAccessKey()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, key)
		return err
	case *initFlag, *show, *public:
		cfg, err := config.New(*path)
		if err != nil {
			return err
		}
		defer cfg.Access.Close()
		if *initFlag {
			return deployment.Init(cfg.Server.DataDir)
		}
		return display(out, cfg, *public)
	default:
		return run.Run(*path)
	}
}

func display(out io.Writer, cfg config.Config, public bool) error {
	d, err := deployment.Load(cfg.Server.DataDir)
	if err != nil {
		return err
	}
	defer d.Close()
	if public {
		raw, err := d.Identity().MarshalBinary()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, base64.StdEncoding.EncodeToString(raw))
		return err
	}
	fp, err := d.Identity().DeploymentFingerprint()
	if err != nil {
		return err
	}
	list, err := cfg.Addresses()
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintln(out, fingerprint.EnglishV1(fp)); err != nil {
		return err
	}
	for _, a := range list {
		endpoint, err := a.Shared(fp)
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintln(out, endpoint.String()); err != nil {
			return err
		}
	}
	return nil
}
