package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

func TestServiceAccess(t *testing.T) {
	a := require.New(t)
	key, err := relayleg.GenerateAccessKey()
	a.NoError(err)
	const listener = "\n[tcp]\nenabled=true\naddress='127.0.0.1:8889'\n"
	const public = "[server]\nversion=3\naccess='public'\n"
	const private = "[server]\nversion=3\naccess='private'\n"
	secret := "access_key='" + key + "'\n"
	for _, bad := range []string{
		"", "[server]\naccess='public'", "[server]\nversion=3",
		"[server]\npassword=''", public + "password=''", public + "password='" + key + "'",
		public + "access_key=''", public + secret, public + "Access='private'",
		private + secret + "endpoints=['wss://example.org/" + key + "']",
		private, private + "access_key=''", private + "access_key='" + strings.ToUpper(key) + "'",
		private + "access_key='" + key, private + secret + "unknown='" + key + "'",
		public + "endpoints=['udp://localhost:1234']",
		public + "endpoints=['tcp://0.0.0.0:1234']",
		public + "endpoints=['tcp://localhost:1234?cert=" + key + "']",
		public + "[session]\nhandshake_timeout='90s'",
		public + "[rate_limit]\ndisabled=true",
		public + "[broker]\nenabled=true\naddress='0.0.0.0:4242'",
		public + "[broker]\nenabled=true\naddress='127.0.0.1:4242'\nregistration_ttl='19s'",
	} {
		t.Setenv(EnvKey, bad+listener)
		_, err := New("")
		a.Error(err)
		a.NotContains(err.Error(), key)
	}
	t.Setenv(EnvKey, private+secret+listener)
	c, err := New("")
	a.NoError(err)
	defer c.Access.Close()
	a.NoError(c.Access.Check())
	a.Nil(c.Server.AccessKey)
	a.NotContains(fmt.Sprintf("%+v", c), key)
}
