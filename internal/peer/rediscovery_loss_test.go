package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

type failedRecordLeg struct {
	carrier
	read, write error
	short       bool
}

func (w *failedRecordLeg) readFrame(accept func(int) bool) ([]byte, error) {
	if w.read != nil {
		return nil, w.read
	}
	return w.carrier.readFrame(accept)
}

func (w *failedRecordLeg) writeFrame(b []byte) (int, error) {
	if w.write != nil {
		return 0, w.write
	}
	if w.short {
		return len(b) - 1, nil
	}
	return w.carrier.writeFrame(b)
}

func TestRediscoveryLossEvidence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		read, write error
		want        attemptResult
	}{
		{"eof", io.EOF, nil, searchTransport},
		{"write closed", nil, fmt.Errorf("closed: %w", net.ErrClosed), searchTransport},
		{"short write", nil, nil, searchTransport},
		{"corrupt frame", ErrFrame, nil, searchTerminal},
		{"idle plus corrupt frame", errors.Join(ErrIdle, ErrFrame), nil, searchTerminal},
		{"mixed error", nil, errors.Join(io.ErrClosedPipe, ErrFrame), searchTerminal},
		{"write idle", nil, ErrIdle, searchTerminal},
		{"canceled", context.Canceled, nil, searchTerminal},
		{"caller expired", nil, context.DeadlineExceeded, searchTerminal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			v, _ := confirmedNew(t, t.Context())
			client, _ := relayMessages(t)
			leg := &failedRecordLeg{carrier: client, read: tc.read, write: tc.write, short: true}
			r, owner := install(t, v, leg)
			_, err := r.dropCause()
			a.ErrorIs(err, peerstate.ErrBusy)
			if tc.read != nil {
				_, err = r.read(false)
			} else {
				err = r.send(chat, []byte("send"))
			}
			a.Error(err)
			r.interrupt()
			got, err := r.dropCause()
			a.NoError(err)
			a.Equal(tc.want, got)
			a.Equal(1, owner.releases)
		})
	}
}

func TestRediscoveryLossOverKCP(t *testing.T) {
	a := require.New(t)
	left, right := confirmedNew(t, t.Context())
	wire, accept := kcpStreams(t)
	client, _ := install(t, left, wire)
	sent := asyncSend(func() error { return client.send(chat, []byte("test")) })
	server, _ := install(t, right, accept())
	_, err := server.read(false)
	a.NoError(err)
	a.NoError(<-sent)

	client.interrupt()
	got, err := client.dropCause()
	a.NoError(err)
	a.Equal(searchTerminal, got)
	_, err = server.read(false)
	a.Error(err)
	got, err = server.dropCause()
	a.NoError(err)
	a.Equal(searchTransport, got)
}

func TestRediscoveryIdleThenDrop(t *testing.T) {
	a := require.New(t)
	v, _ := confirmedNew(t, t.Context())
	client, _ := relayMessages(t)
	leg := &failedRecordLeg{carrier: client, read: errors.Join(ErrIdle, os.ErrDeadlineExceeded)}
	r, _ := install(t, v, leg)
	_, err := r.read(false)
	a.ErrorIs(err, ErrIdle)
	_, err = r.dropCause()
	a.ErrorIs(err, peerstate.ErrBusy)
	leg.read = io.ErrUnexpectedEOF
	_, err = r.read(false)
	a.ErrorIs(err, io.ErrUnexpectedEOF)
	got, err := r.dropCause()
	a.NoError(err)
	a.Equal(searchTransport, got)
}

func TestRediscoveryFirstRetirementWins(t *testing.T) {
	for _, what := range []string{"interrupt", "protocol", "close", "write"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			x, y := connected(t)
			leg := holdPairWrite(x)
			wrote := asyncSend(func() error { return x.send(chat, []byte("active")) })
			_, err := y.read(false)
			a.NoError(err)
			<-leg.delivered
			want := searchTerminal
			switch what {
			case "protocol":
				sent := asyncSend(func() error { return writeFrame(y.wire, make([]byte, maxRecord)) })
				_, err = x.read(false)
				a.ErrorIs(err, ErrRecordAuth)
				a.NoError(<-sent)
			case "close":
				sent := asyncSend(func() error { return y.send(closeChat, nil) })
				_, err = x.read(false)
				a.ErrorIs(err, ErrPeerClose)
				a.NoError(<-sent)
			case "interrupt":
				x.interrupt()
			case "write":
				leg.result <- io.ErrClosedPipe
				want = searchTransport
			}
			a.ErrorIs(<-wrote, io.ErrClosedPipe)
			got, err := x.dropCause()
			a.NoError(err)
			a.Equal(want, got)
		})
	}
}

func TestRediscoveryControlAndPairWrites(t *testing.T) {
	for _, what := range []string{"pair", "ping", "pong"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			left, right := pairTestPeers(t)
			lo, hi := pairConnect(t, left, right, pairingCases()[0], pairPipes)
			hi.wire = &failedRecordLeg{carrier: hi.wire, write: io.ErrClosedPipe}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			switch what {
			case "pair":
				q, err := hi.pair.ask(establishPair)
				a.NoError(err)
				a.NotNil(q.send)
				a.ErrorIs(q.send.send(), io.ErrClosedPipe)
			case "ping":
				a.ErrorIs(hi.checkAlive(ctx), io.ErrClosedPipe)
			case "pong":
				sent := asyncSend(func() error { return lo.send(ping, make([]byte, 8)) })
				_, _ = hi.read(false)
				a.NoError(<-sent)
				select {
				case <-hi.done:
				case <-ctx.Done():
					t.Fatal("pong write did not retire connection")
				}
			}
			got, err := hi.dropCause()
			a.NoError(err)
			a.Equal(searchTransport, got)
		})
	}
}
