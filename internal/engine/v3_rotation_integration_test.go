//go:build kamune_v3_integration && (darwin || linux || windows)

package engine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/kamune-org/kamune/internal/peerstate"
	"github.com/kamune-org/kamune/internal/servicepin"
)

func rotationV3Owner(t *testing.T) (*V3TestFile, V3TestOwner, []byte) {
	t.Helper()
	a := require.New(t)
	old := []byte("synthetic old")
	f, err := V3TestInitialize(filepath.Join(t.TempDir(), "store"), old)
	a.NoError(err)
	o, err := f.Open(old)
	a.NoError(err)
	t.Cleanup(func() { a.NoError(o.Close()) })
	return f, o, old
}

func TestV3Rotation(t *testing.T) {
	a := require.New(t)
	f, o, old := rotationV3Owner(t)
	path := testV3File(f.path)
	s := o.Brokers.store
	p := o.Ledger
	a.NoError(p.EnableClient(1))
	pin := enrollV3Test(t, s, 1)
	a.NoError(p.Claim(o.Key, pin.Scope))
	key := serviceKeyV3(t, "wss://deployment.example:443/path")
	ref := servicepin.Installation{15}
	id := syntheticV3Peer(t, 17)
	serviceEditV3(t, s, serviceReadV3(t, s, ref, key), servicepin.Enroll, id)
	var handle peerstate.Handle
	clock, err := peerstate.NewClock(v3TestStart, 0)
	a.NoError(err)
	at, err := clock.Observe(v3TestStart)
	a.NoError(err)
	a.NoError(p.Apply(&pin, func(l *peerstate.Ledger) error {
		r, err := v3TestPair(l, pin)
		if err != nil {
			return err
		}
		handle, err = v3TestSession(l, r, 11, at)
		return err
	}))
	prefs := V3Settings{LocalName: "name", Theme: "dark"}
	_, err = p.Settings(&prefs)
	a.NoError(err)
	a.NoError(p.RecordChat(pin, handle, v3TestID(11), true, v3TestStart, []byte("retained")))
	original := s.key.Identity()
	services := s.services
	cipher := s.pins.cipher
	discards := map[string][]byte{}
	for _, name := range []string{"salt", "wrapped", "ed25519", "mldsa65", "identity", "pins", "peers", "services", "client"} {
		discards[name] = readV3Leaf(t, s, name)
	}
	next := []byte("new passphrase")
	for _, tc := range []struct {
		old, next []byte
		want      error
	}{
		{old, nil, ErrV3Passphrase}, {nil, next, ErrV3Passphrase}, {old, old, ErrV3SamePassphrase},
		{[]byte("wrong"), next, ErrWrongPassphrase},
	} {
		got, err := f.Rotate(t.Context(), &o, tc.old, tc.next)
		a.ErrorIs(err, tc.want)
		a.Nil(got)
	}
	a.NoError(f.CheckUnlock(o, old))
	changed, err := f.Rotate(t.Context(), &o, old, next)
	if runtime.GOOS == "windows" && errors.Is(err, ErrV3Reopen) {
		a.Nil(changed)
		a.NoError(f.CheckUnlock(o, old))
		a.ErrorIs(f.CheckUnlock(o, next), ErrWrongPassphrase)
		a.NoError(o.Close())
		files, err := os.ReadDir(filepath.Dir(path))
		a.NoError(err)
		a.Len(files, 1)
		t.Log("filesystem refused locked replacement, original intact")
		return
	}
	a.NoError(err)
	t.Log("locked replacement succeeded")
	a.Equal(f.Account(), changed.Account())
	a.False(os.SameFile(f.info, changed.info))
	a.ErrorIs(f.CheckPath(), ErrV3Changed)
	a.NotSame(cipher, s.pins.cipher)
	a.NoError(changed.CheckUnlock(o, next))
	a.ErrorIs(changed.CheckUnlock(o, old), ErrWrongPassphrase)
	a.NoError(p.RecordChat(pin, handle, v3TestID(11), false, v3TestStart, []byte("after")))
	a.NoError(o.Close())
	raw, err := os.ReadFile(path)
	a.NoError(err)
	for name, data := range discards {
		a.False(bytes.Contains(raw, data), name)
	}
	files, err := os.ReadDir(filepath.Dir(path))
	a.NoError(err)
	a.Len(files, 1)
	_, err = V3TestReopen(f.path, old)
	a.ErrorIs(err, ErrWrongPassphrase)
	fresh, err := V3TestReopen(f.path, next)
	a.NoError(err)
	defer fresh.Close()
	a.Equal(original, fresh.Key.Identity())
	a.Equal(services, fresh.Brokers.store.services)
	pin2, err := fresh.Pins.Snapshot(t.Context())
	a.NoError(err)
	a.Equal(pin.Identity, pin2.Identity)
	a.Equal(pin.Number, pin2.Number)
	l := fresh.Ledger
	a.NoError(l.EnableClient(1))
	a.NoError(l.Claim(fresh.Key, pin2.Scope))
	a.NoError(l.Read(&pin2, func(book *peerstate.Ledger) error {
		a.Contains(book.Peers, pin.Identity)
		a.Contains(book.Sessions, v3TestID(11))
		return nil
	}))
	settings, err := l.Settings(nil)
	a.NoError(err)
	a.Equal(prefs, settings)
	history, _, err := l.History()
	a.NoError(err)
	a.Len(history, 1)
	a.Len(history[0].Messages, 2)
	a.Equal("retained", string(history[0].Messages[0].Data))
	a.Equal("after", string(history[0].Messages[1].Data))
}

func TestV3RotationPublicationBoundary(t *testing.T) {
	a := require.New(t)
	f, o, old := rotationV3Owner(t)
	next := []byte("synthetic new")
	fault := errors.New("simulated failure")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fail := func(after bool) func(*V3TestFile) (*v3RotationStage, error) {
		return func(f *V3TestFile) (*v3RotationStage, error) {
			st, err := stageV3Rotation(f)
			if err != nil {
				return nil, err
			}
			publish := st.publish
			st.publish = func() (bool, error) {
				if !after {
					return false, fault
				}
				ok, err := publish()
				if err != nil {
					return ok, err
				}
				return ok, fault
			}
			return st, nil
		}
	}
	_, err := f.rotate(ctx, &o, old, next, fail(false))
	if runtime.GOOS == "windows" && errors.Is(err, ErrV3Reopen) {
		a.NoError(f.CheckUnlock(o, old))
		return
	}
	a.ErrorIs(err, fault)
	a.NoError(f.CheckUnlock(o, old))
	_, err = f.rotate(ctx, &o, old, next, func(f *V3TestFile) (*v3RotationStage, error) {
		st, err := stageV3Rotation(f)
		cancel()
		return st, err
	})
	a.ErrorIs(err, context.Canceled)
	a.NoError(f.CheckUnlock(o, old))
	got, err := f.rotate(t.Context(), &o, old, next, fail(true))
	if runtime.GOOS == "windows" && errors.Is(err, ErrV3Reopen) {
		a.Nil(got)
		a.NoError(f.CheckUnlock(o, old))
		return
	}
	a.NotNil(got)
	a.ErrorIs(err, fault)
	a.ErrorIs(err, ErrReopen)
	a.ErrorIs(o.CheckBrokerOwner(), ErrV3Closed)
	fresh, err := V3TestReopen(f.path, next)
	a.NoError(err)
	a.NoError(fresh.Close())
	files, err := os.ReadDir(filepath.Dir(testV3File(f.path)))
	a.NoError(err)
	a.Len(files, 1)
}

func TestV3RotationChecksSourceImage(t *testing.T) {
	a := require.New(t)
	f, o, old := rotationV3Owner(t)
	active := pairForBrokerV3(t, o)
	witness, err := active.capture(t.Context())
	a.NoError(err)
	next := []byte("fresh")
	_, err = f.Rotate(t.Context(), &o, []byte("wrong"), next)
	a.ErrorIs(err, ErrWrongPassphrase)
	a.NoError(active.check(witness))
	s := o.Brokers.store
	a.NoError(s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(v3Bucket))
		key := []byte("wrapped")
		value := bytes.Clone(b.Get(key))
		value[0] ^= 1
		return b.Put(key, value)
	}))
	_, err = f.Rotate(t.Context(), &o, old, next)
	a.ErrorIs(err, ErrV3Changed)
	a.Error(active.check(witness))
}
