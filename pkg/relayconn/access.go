//go:build !kamune_v3_profile || kamune_v3_integration

package relayconn

import (
	"bytes"
	"errors"
	"io"
	"os"

	"github.com/kamune-org/kamune/internal/engine"
	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/relayconn/relayleg"
)

var ErrAccessConfig = errors.New("invalid local relay access settings")

// LocalRelay is for the application owner, before starting any client.
// No secret, route or access mode is selected by a protocol message.
// The caller must close Access after all the client's workers stop.
func LocalRelay() (Client, error) {
	return LoadRelay(os.Getenv("KAMUNE_V3_RELAY_ACCESS"),
		os.Getenv("KAMUNE_V3_RELAY_ENDPOINT"),
		os.Getenv("KAMUNE_V3_RELAY_KEY_FILE"))
}

// LoadRelay reads a separately provisioned key once. Never expose the
// path, its contents or a partial configuration in a diagnostic.
func LoadRelay(mode, endpoint, path string) (Client, error) {
	var zero Client
	if mode == "public" && endpoint == "" && path == "" {
		return PublicRelay(), nil
	}
	if mode != "private" || path == "" {
		return zero, ErrAccessConfig
	}
	scope, err := serviceaddr.ParseShared(endpoint)
	if err != nil || scope.Transport() == serviceaddr.UDP {
		return zero, ErrAccessConfig
	}
	f, err := engine.V3OpenSecret(path)
	if err != nil {
		return zero, ErrAccessConfig
	}
	// 57 ASCII bytes plus an optional line ending and an overflow byte.
	var raw [60]byte
	defer clear(raw[:])
	n, err := io.ReadFull(f, raw[:])
	if f.Close() != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		return zero, ErrAccessConfig
	}
	key := bytes.TrimSuffix(raw[:n], []byte("\r\n"))
	if len(key) == n {
		key = bytes.TrimSuffix(key, []byte("\n"))
	}
	if len(key) != 57 || bytes.Contains([]byte(endpoint), key) ||
		bytes.Contains([]byte(path), key) {
		return zero, ErrAccessConfig
	}
	access, err := relayleg.PrivateAccess(string(key))
	if err != nil {
		return zero, ErrAccessConfig
	}
	return Client{Access: access, AccessEndpoint: scope}, nil
}

// PublicRelay explicitly selects relays without an access key.
func PublicRelay() Client {
	return Client{Access: relayleg.PublicAccess()}
}
