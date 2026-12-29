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

var ErrV3AccessConfig = errors.New("invalid local relay access settings")

// LocalV3Relay is for the application owner, before starting any client.
// No secret, route or access mode is selected by a protocol message.
// The caller must close Access after all the client's workers stop.
func LocalV3Relay() (V3Client, error) {
	return LoadV3Relay(os.Getenv("KAMUNE_V3_RELAY_ACCESS"),
		os.Getenv("KAMUNE_V3_RELAY_ENDPOINT"),
		os.Getenv("KAMUNE_V3_RELAY_KEY_FILE"))
}

// LoadV3Relay reads a separately provisioned key once. Never expose the
// path, its contents or a partial configuration in a diagnostic.
func LoadV3Relay(mode, endpoint, path string) (V3Client, error) {
	var zero V3Client
	if mode == "public" && endpoint == "" && path == "" {
		return PublicV3Relay(), nil
	}
	if mode != "private" || path == "" {
		return zero, ErrV3AccessConfig
	}
	scope, err := serviceaddr.ParseShared(endpoint)
	if err != nil || scope.Transport() == serviceaddr.UDP {
		return zero, ErrV3AccessConfig
	}
	f, err := engine.V3OpenSecret(path)
	if err != nil {
		return zero, ErrV3AccessConfig
	}
	// 57 ASCII bytes plus an optional line ending and an overflow byte.
	var raw [60]byte
	defer clear(raw[:])
	n, err := io.ReadFull(f, raw[:])
	if f.Close() != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		return zero, ErrV3AccessConfig
	}
	key := bytes.TrimSuffix(raw[:n], []byte("\r\n"))
	if len(key) == n {
		key = bytes.TrimSuffix(key, []byte("\n"))
	}
	if len(key) != 57 || bytes.Contains([]byte(endpoint), key) ||
		bytes.Contains([]byte(path), key) {
		return zero, ErrV3AccessConfig
	}
	access, err := relayleg.PrivateAccess(string(key))
	if err != nil {
		return zero, ErrV3AccessConfig
	}
	return V3Client{Access: access, AccessEndpoint: scope}, nil
}

// PublicV3Relay explicitly selects relays without an access key.
func PublicV3Relay() V3Client {
	return V3Client{Access: relayleg.PublicAccess()}
}
