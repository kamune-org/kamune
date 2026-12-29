//go:build kamune_v3_integration || kamune_v3_profile

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"unicode/utf8"

	"github.com/zalando/go-keyring"

	"github.com/kamune-org/kamune/pkg/client"
)

// Dispatcher for the v3 stdio contract. No fallback to the v2
// handler, including on malformed input or an unsuccessful unlock.
type v3Daemon struct {
	d          *Daemon
	storage    *client.V3Client
	shutdownID ID
	v3Workers
	mu sync.Mutex
}

func v3Keys() client.V3Keychain {
	return client.V3Keychain{
		Get: keyring.Get, Set: keyring.Set,
		Delete: func(service, account string) error {
			err := keyring.Delete(service, account)
			if errors.Is(err, keyring.ErrNotFound) {
				return nil
			}
			return err
		},
	}
}

// Read an exact object. Standard struct unmarshalling alone accepts
// duplicate, case-aliased and null fields, including an absent verdict.
func v3Fields(raw []byte, fields map[string]any) bool {
	if !json.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return false
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		dst := fields[name]
		if err != nil || !ok || dst == nil {
			return false
		}
		delete(fields, name)
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) ||
			json.Unmarshal(value, dst) != nil {
			return false
		}
	}
	return true
}

type v3OpenParams struct {
	Mode client.V3Mode `json:"mode"`
	Path string        `json:"path"`
}

type v3SelectionData struct {
	ID   string `json:"selection_id"`
	Path string `json:"path"`
}

type v3SubmitParams struct {
	ID         string `json:"selection_id"`
	Passphrase string `json:"passphrase"`
	Use        bool   `json:"use_keychain"`
	Save       bool   `json:"save_to_keychain"`
}

func (v *v3Daemon) handleLine(line []byte) {
	var cmd Command
	fields := map[string]any{
		"type": &cmd.Type, "id": &cmd.ID, "cmd": &cmd.CMD, "params": &cmd.Params,
	}
	if len(line) > maxScanTokenSize || !utf8.Valid(line) ||
		!v3Fields(line, fields) ||
		len(fields) != 0 || cmd.Type != "cmd" || cmd.ID == "" {
		v.d.emitError("", "invalid_json", "invalid v3 command")
		return
	}
	switch cmd.CMD {
	case CmdShutdown:
		if v3Fields(cmd.Params, map[string]any{}) {
			v.shutdownID = cmd.ID
			return
		}
	case CmdOpenStorage:
		var p v3OpenParams
		params := map[string]any{"mode": &p.Mode, "path": &p.Path}
		if v3Fields(cmd.Params, params) && len(params) == 0 {
			v.open(cmd.ID, p)
			return
		}
	case CmdSubmitPassphrase:
		var p v3SubmitParams
		params := map[string]any{
			"selection_id": &p.ID, "passphrase": &p.Passphrase,
			"use_keychain": &p.Use, "save_to_keychain": &p.Save,
		}
		if v3Fields(cmd.Params, params) && len(params) == 0 {
			v.submit(cmd.ID, p)
			return
		}
	default:
		v.applicationCommand(cmd)
		return
	}
	v.d.emitError(cmd.ID, "invalid_params", "invalid v3 parameters")
}

func (v *v3Daemon) open(id ID, p v3OpenParams) {
	s, err := v.storage.Select(client.V3StorageRequest{Mode: p.Mode, Path: p.Path})
	if err != nil {
		v.fail(id, err)
		return
	}
	if p.Mode == client.V3Incognito {
		v.submit(id, v3SubmitParams{ID: s.ID()})
		return
	}
	v.d.emit(EvtResponse, id, v3SelectionData{ID: s.ID(), Path: s.Path()})
}

func (v *v3Daemon) submit(id ID, p v3SubmitParams) {
	pass := []byte(p.Passphrase)
	defer clear(pass)
	v.mu.Lock()
	defer v.mu.Unlock()
	ready, err := v.storage.Submit(p.ID, pass, p.Use, p.Save)
	if err != nil {
		v.fail(id, err)
		return
	}
	v.d.emit(EvtReady, id, ready)
	v.watchProfile(ready)
}

func (v *v3Daemon) fail(id ID, err error) {
	code := "storage_open_failed"
	switch {
	case errors.Is(err, client.ErrV3Selection):
		code = "stale_selection"
	case errors.Is(err, client.ErrV3Unlock):
		code = "wrong_passphrase"
	case errors.Is(err, client.ErrV3Passphrase):
		code = "passphrase_required"
	case errors.Is(err, client.ErrV3Keychain):
		code = "keychain_unavailable"
	case errors.Is(err, client.ErrV3Request):
		code = "invalid_params"
	case errors.Is(err, os.ErrExist):
		code = "storage_exists"
	case errors.Is(err, os.ErrNotExist):
		code = "storage_missing"
	}
	v.d.emitError(id, code, "could not open the selected v3 store")
}
