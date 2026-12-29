//go:build kamune_v3_integration && (darwin || linux || windows)

package main

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/clienttest"
	"github.com/kamune-org/kamune/pkg/relayconn"
	"github.com/kamune-org/kamune/pkg/relayconn/broker"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

// Started only by the Bus interoperability test. The first line links
// pre-bound test sockets. An empty line simulates loss of the current
// UDP socket. Neither control is part of the daemon protocol.
func TestV3StdioPeer(t *testing.T) {
	if os.Getenv("KAMUNE_TEST_STDIO") != "1" {
		t.Skip("Bus test helper")
	}
	a := require.New(t)
	reader := bufio.NewScanner(os.Stdin)
	reader.Buffer(nil, maxScanTokenSize)
	a.True(reader.Scan())
	var remote clienttest.Mappings
	a.NoError(json.Unmarshal(reader.Bytes(), &remote))
	pool := clienttest.NewPool(t, false)
	local := broker.V3TestLink(t, pool.Sockets, remote)
	a.NoError(json.NewEncoder(os.Stdout).Encode(local))
	access := relayleg.PublicAccess()
	defer access.Close()
	d := newDaemon(t.Context(), os.Stdout)
	defer d.cancel()
	v, err := d.v3Client(relayconn.V3Client{Access: access})
	a.NoError(err)
	defer func() { a.NoError(v.close()) }()
	var installed bool
	for reader.Scan() {
		if len(reader.Bytes()) == 0 {
			pool.Drop(t)
			continue
		}
		if id, ok := strings.CutPrefix(reader.Text(), "drop_direct "); ok {
			profile, chat, found := strings.Cut(id, " ")
			a.True(found)
			a.NoError(v.storage.V3TestDropDirect(profile, chat))
			continue
		}
		v.handleLine(reader.Bytes())
		if !installed && v.storage.Active() != nil {
			pool.Install(v.storage)
			installed = true
		}
	}
	a.NoError(reader.Err())
}
