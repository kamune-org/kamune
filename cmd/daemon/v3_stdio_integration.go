//go:build kamune_v3_integration

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/kamune-org/kamune/pkg/relayconn"
)

// runV3Daemon owns both streams. Close must unblock pending I/O. The
// caller owns the locally configured access policy until this returns.
// There is no startup ready event before an explicit profile is open.
func runV3Daemon(
	ctx context.Context, in io.ReadCloser, out io.WriteCloser,
	relay relayconn.V3TestClient,
) error {
	closeIO := sync.OnceFunc(func() {
		_ = in.Close()
		_ = out.Close()
	})
	defer closeIO()
	if err := relay.Check(); err != nil {
		return err
	}

	life, fail := context.WithCancelCause(ctx)
	defer fail(nil)
	stop := context.AfterFunc(life, closeIO)
	defer stop()
	run, cancel := context.WithCancel(life)
	defer cancel()
	sink := &v3Output{out: out, fail: fail}
	d := &Daemon{
		ctx: run, cancel: cancel,
		output: json.NewEncoder(sink),
	}
	v, err := d.v3Client(relay)
	if err != nil {
		return err
	}
	//nolint:contextcheck // Both the dispatcher and client own run.
	err = v.readCommands(in)
	if v.shutdownID == "" {
		// EOF or interrupted input cannot leave a blocked event writer.
		sink.ending.Store(true)
		cancel()
		closeIO()
	}
	closed := v.close()
	if v.shutdownID != "" && life.Err() == nil {
		if closed == nil {
			d.emit(EvtResponse, v.shutdownID, MapS{"status": "ok"})
		} else {
			d.emitError(v.shutdownID, "shutdown_failed", "could not close profile")
		}
	}
	return errors.Join(context.Cause(life), err, closed)
}

type v3Output struct {
	out    io.Writer
	fail   context.CancelCauseFunc
	ending atomic.Bool
}

func (w *v3Output) Write(data []byte) (int, error) {
	n, err := w.out.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		if w.ending.Load() {
			// Closing stdout after EOF also wakes an in-flight writer.
			return len(data), nil
		}
		w.fail(err)
	}
	return n, err
}

func (v *v3Daemon) readCommands(in io.Reader) error {
	reader := bufio.NewReaderSize(in, maxScanTokenSize)
	for v.d.ctx.Err() == nil && v.shutdownID == "" {
		line, large, err := readLine(reader)
		if v.d.ctx.Err() != nil {
			break
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if large {
			v.d.emitError("", "line_too_long", "v3 command too long")
		} else if len(line) > 0 {
			v.handleLine(line)
			clear(line)
		}
		if err != nil {
			break
		}
	}
	return nil
}

func (v *v3Daemon) close() error {
	v.d.cancel()
	err := v.storage.Close()
	v.pumps.Wait()
	return err
}
