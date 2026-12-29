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
type dispatcher struct {
	d          *Daemon
	storage    *client.Client
	shutdownID ID
	workers
	mu sync.Mutex
}

func keys() client.Keychain {
	return client.Keychain{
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
func decodeFields(raw []byte, fields map[string]any) bool {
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

type openParams struct {
	Mode client.Mode `json:"mode"`
	Path string      `json:"path"`
}

type selectionData struct {
	ID   string `json:"selection_id"`
	Path string `json:"path"`
}

type submitParams struct {
	ID         string `json:"selection_id"`
	Passphrase string `json:"passphrase"`
	Use        bool   `json:"use_keychain"`
	Save       bool   `json:"save_to_keychain"`
}

func (v *dispatcher) handleLine(line []byte) {
	var cmd Command
	fields := map[string]any{
		"type": &cmd.Type, "id": &cmd.ID, "cmd": &cmd.CMD, "params": &cmd.Params,
	}
	if len(line) > maxScanTokenSize || !utf8.Valid(line) ||
		!decodeFields(line, fields) ||
		len(fields) != 0 || cmd.Type != "cmd" || cmd.ID == "" {
		v.d.emitError("", "invalid_json", "invalid v3 command")
		return
	}
	switch cmd.CMD {
	case CmdShutdown:
		if decodeFields(cmd.Params, map[string]any{}) {
			v.shutdownID = cmd.ID
			return
		}
	case CmdOpenStorage:
		var p openParams
		params := map[string]any{"mode": &p.Mode, "path": &p.Path}
		if decodeFields(cmd.Params, params) && len(params) == 0 {
			v.open(cmd.ID, p)
			return
		}
	case CmdSubmitPassphrase:
		var p submitParams
		params := map[string]any{
			"selection_id": &p.ID, "passphrase": &p.Passphrase,
			"use_keychain": &p.Use, "save_to_keychain": &p.Save,
		}
		if decodeFields(cmd.Params, params) && len(params) == 0 {
			v.submit(cmd.ID, p)
			return
		}
	default:
		v.applicationCommand(cmd)
		return
	}
	v.d.emitError(cmd.ID, "invalid_params", "invalid v3 parameters")
}

func (v *dispatcher) open(id ID, p openParams) {
	s, err := v.storage.Select(client.StorageRequest{Mode: p.Mode, Path: p.Path})
	if err != nil {
		v.fail(id, err)
		return
	}
	if p.Mode == client.Incognito {
		v.submit(id, submitParams{ID: s.ID()})
		return
	}
	v.d.emit(EvtResponse, id, selectionData{ID: s.ID(), Path: s.Path()})
}

func (v *dispatcher) submit(id ID, p submitParams) {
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

func (v *dispatcher) fail(id ID, err error) {
	code := "storage_open_failed"
	switch {
	case errors.Is(err, client.ErrSelection):
		code = "stale_selection"
	case errors.Is(err, client.ErrUnlock):
		code = "wrong_passphrase"
	case errors.Is(err, client.ErrPassphrase):
		code = "passphrase_required"
	case errors.Is(err, client.ErrKeychain):
		code = "keychain_unavailable"
	case errors.Is(err, client.ErrRequest):
		code = "invalid_params"
	case errors.Is(err, os.ErrExist):
		code = "storage_exists"
	case errors.Is(err, os.ErrNotExist):
		code = "storage_missing"
	}
	v.d.emitError(id, code, "could not open the selected v3 store")
}
