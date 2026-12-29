//go:build kamune_v3_integration || kamune_v3_profile

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
)

// Both builds own the streams and shut down the profile before
// acknowledging shutdown. A failed profile open never selects v2.
func runV3Stream(
	ctx context.Context, in io.ReadCloser, out io.WriteCloser,
	open func(*Daemon) (*v3Daemon, error),
) error {
	closeIO := sync.OnceFunc(func() {
		_ = in.Close()
		_ = out.Close()
	})
	defer closeIO()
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
	v, err := open(d)
	if err != nil {
		return err
	}
	err = readV3Commands(run, in, v.dispatch)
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

func (v *v3Daemon) dispatch(line []byte, large bool) bool {
	if large {
		v.d.emitError("", "line_too_long", "v3 command too long")
	} else if len(line) > 0 {
		v.handleLine(line)
	}
	return v.shutdownID == ""
}

func readV3Commands(
	ctx context.Context, in io.Reader, dispatch func([]byte, bool) bool,
) error {
	reader := bufio.NewReaderSize(in, maxScanTokenSize)
	for ctx.Err() == nil {
		line, large, err := readLine(reader)
		if ctx.Err() != nil {
			clear(line)
			break
		}
		if err != nil && !errors.Is(err, io.EOF) {
			clear(line)
			return err
		}
		more := dispatch(line, large)
		clear(line)
		if !more || err != nil {
			break
		}
	}
	return nil
}

func (v *v3Daemon) close() error {
	v.d.cancel()
	err := v.storage.Close()
	v.wait()
	return err
}
