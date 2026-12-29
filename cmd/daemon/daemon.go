package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
)

// Daemon owns the lifetime and serialized output of one stdio stream.
type Daemon struct {
	ctx      context.Context
	cancel   context.CancelFunc
	output   *json.Encoder
	outputMu sync.Mutex
}

func newDaemon(ctx context.Context, out io.Writer) *Daemon {
	ctx, cancel := context.WithCancel(ctx)
	return &Daemon{ctx: ctx, cancel: cancel, output: json.NewEncoder(out)}
}

// emit sends an event to stdout
func (d *Daemon) emit(evt Evt, correlationID ID, data any) {
	d.outputMu.Lock()
	defer d.outputMu.Unlock()

	event := Event{
		Type: "evt",
		Evt:  evt,
		ID:   correlationID,
		Data: data,
	}
	if err := d.output.Encode(event); err != nil {
		slog.Error("failed to emit event", slog.Any("error", err))
	}
}

// emitError sends an error event
func (d *Daemon) emitError(correlationID ID, code string, errMsg string) {
	d.emit(EvtError, correlationID, MapS{"error": errMsg, "code": code})
}

// readLine returns the next line of r, newline included. The line is
// valid until the next read from r. A line that does not fit in r's
// buffer is read to its end and dropped, and tooLong is set. At the end
// of r it returns the last line, which may lack a newline, with err set.
func readLine(r *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		line, err = r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			tooLong = true
			continue
		}
		if tooLong {
			return nil, true, err
		}
		return line, false, err
	}
}
