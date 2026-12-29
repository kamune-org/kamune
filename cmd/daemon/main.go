// Package main serves the Kamune v3 JSON protocol over stdio.
package main

import "encoding/json"

const maxScanTokenSize = 1 << 20

type (
	ID   string
	CMD  string
	Evt  string
	MapS = map[string]string
)

const (
	CmdOpenStorage      CMD = "open_storage"
	CmdSubmitPassphrase CMD = "submit_passphrase"
	CmdChangePassphrase CMD = "change_passphrase"
	CmdVerifyResponse   CMD = "verify_response"
	CmdShutdown         CMD = "shutdown"
	EvtReady            Evt = "ready"
	EvtVerifyPeer       Evt = "verify_peer"
	EvtError            Evt = "error"
	EvtResponse         Evt = "response"
)

// Command represents an incoming command from stdin
type Command struct {
	Type   string          `json:"type"` // Always "cmd"
	CMD    CMD             `json:"cmd"`
	ID     ID              `json:"id"`
	Params json.RawMessage `json:"params"`
}

// Event represents an outgoing event to stdout
type Event struct {
	Data any    `json:"data"`
	Type string `json:"type"`
	Evt  Evt    `json:"evt"`
	ID   ID     `json:"id,omitempty"`
}
