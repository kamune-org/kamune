package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/cmd/relay/internal/config"
	"github.com/kamune-org/kamune/cmd/relay/internal/deployment"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
	"github.com/kamune-org/kamune/pkg/fingerprint"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

func TestOperatorLifecycle(t *testing.T) {
	a := require.New(t)
	root := t.TempDir()
	path := filepath.Join(root, "state")
	var out bytes.Buffer
	t.Setenv(config.EnvKey, "deliberately invalid")
	a.NoError(command([]string{"-generate-access-key"}, &out))
	key := strings.TrimSpace(out.String())
	acc, err := relayleg.PrivateAccess(key)
	a.NoError(err)
	acc.Close()
	out.Reset()
	file := filepath.Join(root, "service.toml")
	cfg := fmt.Sprintf(`[server]
version=3
access="public"
data_dir=%q
[broker]
enabled=true
address="127.0.0.1:3414"
`, path)
	a.NoError(os.WriteFile(file, []byte(cfg), 0600))
	do := func(flag string) error {
		out.Reset()
		return command([]string{"-c", file, flag}, &out)
	}
	a.ErrorIs(do("-identity"), deployment.ErrState)
	a.ErrorIs(do("-public-identity"), deployment.ErrState)
	a.Empty(out.String())
	a.ErrorIs(command([]string{"-c", file}, &out), deployment.ErrState)
	a.NoDirExists(path)
	a.NoError(do("-init"))
	a.Error(do("-init"))
	a.NoError(do("-identity"))
	first := out.String()
	d, err := deployment.Load(path)
	a.NoError(err)
	id := d.Identity()
	fp, err := id.DeploymentFingerprint()
	d.Close()
	a.NoError(err)
	english := fingerprint.EnglishV1(fp)
	a.True(strings.HasPrefix(first, english+"\nudp://"))
	cfg = strings.Replace(cfg, `access="public"`, `access="private"`+"\naccess_key="+fmt.Sprintf("%q", key), 1)
	cfg += "\n[tcp]\nenabled=true\naddress=\"127.0.0.1:3415\"\n"
	a.NoError(os.WriteFile(file, []byte(cfg), 0600))
	a.NoError(do("-identity"))
	a.NotContains(out.String(), key)
	a.True(strings.HasPrefix(out.String(), english+"\n"))
	lines := strings.Split(strings.TrimSpace(strings.TrimPrefix(out.String(), english)), "\n")
	a.Len(lines, 2)
	for _, line := range lines {
		ep, err := serviceaddr.ParseShared(line)
		a.NoError(err)
		a.Equal(fp, ep.Digest())
	}
	a.Equal(first, english+"\n"+lines[1]+"\n")
	a.NoError(do("-public-identity"))
	raw, err := id.MarshalBinary()
	a.NoError(err)
	a.Len(raw, attest.PublicIdentitySize)
	a.True(out.String() == base64.StdEncoding.EncodeToString(raw)+"\n")
	a.NotContains(out.String(), key)
	a.NoError(do("-identity"))
	a.True(strings.HasPrefix(out.String(), english+"\n"))
	entries, err := os.ReadDir(path)
	a.NoError(err)
	a.Len(entries, 1)
	for _, args := range [][]string{{"-generate-access-key", "-init"}, {"-identity", "-init"}, {"-identity", "-public-identity"}, {"-public-identity", "-generate-access-key"}, {"-password", key}, {"-" + key}} {
		out.Reset()
		err = command(args, &out)
		a.Error(err)
		a.NotContains(err.Error(), key)
		a.Empty(out.String())
	}
}
