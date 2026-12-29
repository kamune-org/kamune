//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func TestV3ClientFullHistory(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	o, err := v3TestOwner(s, nil)
	a.NoError(err)
	port := o.Ledger
	a.NoError(port.EnableClient(1))
	pin := enrollV3Test(t, s, 1)
	a.NoError(port.Claim(o.Key, pin.Scope))
	var h peerstate.Handle
	clock, err := peerstate.NewClock(v3TestStart, 0)
	a.NoError(err)
	stamp, err := clock.Observe(v3TestStart)
	a.NoError(err)
	a.NoError(port.Apply(&pin, func(l *peerstate.Ledger) error {
		r, err := v3TestPair(l, pin)
		if err != nil {
			return err
		}
		h, err = v3TestSession(l, r, 12, stamp)
		return err
	}))
	first := bytes.Repeat([]byte("keep this message!"), 10600)
	id := v3TestID(12)
	a.ErrorIs(port.RecordChat(pin, peerstate.Handle{}, id, true, v3TestStart, first), peerstate.ErrStale)
	a.NoError(port.RecordChat(pin, h, id, true, v3TestStart, first))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = port.WaitHistoryWarning(ctx)
	a.ErrorIs(err, context.Canceled)
	for range 2 {
		a.NoError(port.RecordChat(pin, h, id, false, v3TestStart, make([]byte, 12<<10)))
		warning, err := port.WaitHistoryWarning(t.Context())
		a.NoError(err)
		a.Equal("history_full", warning)
	}
	threads, w, err := port.History()
	a.NoError(err)
	a.Equal("history_full", w)
	a.Len(threads, 1)
	a.Len(threads[0].Messages, 1)
	a.True(bytes.Equal(first, threads[0].Messages[0].Data))
	clear(threads[0].Messages[0].Data)
	for _, bad := range []V3Settings{{LocalName: "x\ny"}, {Theme: "bad"}, {LogLevel: "bad"}} {
		_, err = port.Settings(&bad)
		a.ErrorIs(err, ErrV3Client)
	}
	prefs := V3Settings{LocalName: "private local name", Theme: "dark", LogLevel: "warn", DisableHistory: true}
	_, err = port.Settings(&prefs)
	a.NoError(err)
	a.NoError(port.RecordChat(pin, h, id, true, v3TestStart, []byte("disabled")))
	a.NoError(o.Close())
	_, err = port.WaitHistoryWarning(t.Context())
	a.ErrorIs(err, ErrV3Closed)
	raw, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	a.False(bytes.Contains(raw, first[:64]))
	a.False(bytes.Contains(raw, []byte(prefs.LocalName)))
	for _, app := range []uint8{2, 1} {
		fresh, err := V3TestReopen(path, pass)
		a.NoError(err)
		p, err := fresh.Pins.Snapshot(t.Context())
		a.NoError(err)
		a.NoError(fresh.Ledger.EnableClient(app))
		a.NoError(fresh.Ledger.Claim(fresh.Key, p.Scope))
		got, err := fresh.Ledger.Settings(nil)
		a.NoError(err)
		if app == 2 {
			a.Empty(got)
		} else {
			a.Equal(prefs, got)
		}
		saved, warning, err := fresh.Ledger.History()
		a.NoError(err)
		a.Empty(warning)
		a.Len(saved, 1)
		a.False(saved[0].Archived)
		a.Len(saved[0].Messages, 1)
		a.True(bytes.Equal(first, saved[0].Messages[0].Data))
		a.NoError(fresh.Close())
	}
}

func TestV3ClientRejectCorruption(t *testing.T) {
	a := require.New(t)
	s, path, pass := testV3Writer(t)
	a.NoError(s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(v3Bucket))
		key := []byte("client")
		value := bytes.Clone(b.Get(key))
		value[len(value)-1] ^= 1
		return b.Put(key, value)
	}))
	a.NoError(s.Close())
	before, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	_, err = V3TestReopen(path, pass)
	a.Error(err)
	after, err := os.ReadFile(testV3File(path))
	a.NoError(err)
	a.True(bytes.Equal(before, after))
}
