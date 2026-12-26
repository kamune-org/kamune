package peerstate

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peercred"
)

func TestLedgerLengths(t *testing.T) {
	a := require.New(t)
	a.Equal(12, headerSize)
	a.Equal(2236, peerWidth)
	a.Equal(188, entryWidth)
	const maxSize = 119692
	a.Equal(maxSize, ledgerSize(PeerLimit, SessionLimit))
	for _, pins := range []int{0, 1, 31, 32} {
		var allowed [maxSize + 1]bool
		for p := range pins + 1 {
			for n := range 257 {
				allowed[12+p*2236+n*188] = true
			}
		}
		for n, want := range allowed {
			if ValidSize(n, pins) != want {
				t.Fatalf("unexpected length decision for %d bytes, %d pins", n, pins)
			}
		}
	}
	a.False(ValidSize(maxSize+1, 32))
	a.False(ValidSize(-1, 1))
	a.False(ValidSize(12, 33))
	a.False(ValidSize(12, -1))
}

func TestPeerLedgerLayout(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	s := l.Sessions[firstID]
	p := l.Peers[s.Remote]
	wire, err := s.Remote.MarshalBinary()
	a.NoError(err)
	l.Uncertain = true
	l.Floor = observe(t, c, time.Minute).UTC()
	a.NoError(s.Refresh(h, c.last))
	s.DenyFallback = true
	first := arm(t, p)
	compare(t, p, arm(t, p), Generation{}, true, Disagreement)
	// The first marker is still live, even though superseded for comparison.
	raw, err := l.Encode()
	a.NoError(err)
	defer clear(raw)
	a.Equal(len(raw), cap(raw))
	want := make([]byte, 12+2236+188)
	defer clear(want)
	put := binary.BigEndian.PutUint64
	put(want, uint64(start.Add(time.Minute).UnixNano()))
	want[8], want[9], want[11] = 1, 1, 1
	copy(want[12:], wire)
	pair := want[12+1986:]
	pair[0] = 3
	put(pair[1:], 1)
	put(pair[9:], 1)
	put(pair[17:], 2)
	pair[25], pair[57], pair[121] = 1, 3, 1
	put(pair[122:], 1)
	row := want[12+2236:]
	copy(row, firstID)
	row[25] = 1
	put(row[57:], 1)
	row[65], row[66], row[67] = 1, 1, 2
	put(row[68:], uint64(start.UnixNano()))
	put(row[76:], uint64(start.UnixNano()))
	put(row[84:], uint64(start.Add(time.Minute).UnixNano()))
	row[124] = 4
	a.True(bytes.Equal(raw, want))
	decoded, err := Decode(l.Local, raw)
	a.NoError(err)
	defer decoded.Discard()
	clear(raw)
	out, err := decoded.Encode()
	a.NoError(err)
	defer clear(out)
	a.True(bytes.Equal(want, out))
	d := decoded.Sessions[firstID]
	a.Equal(Active, d.State)
	a.False(d.Owns(h))
	a.True(d.Pool == s.Pool)
	a.Equal(l.Floor, decoded.Floor)
	a.True(decoded.Uncertain)
	a.ErrorIs(decoded.Peers[s.Remote].Cancel(first), ErrStale)
	decoded.Restart()
	a.Equal(Unclean, d.State)
	a.Zero(d.Ended)
	a.Equal(l.Floor, d.Checkpoint.UTC())
	a.NoError(decoded.Validate())
}

func TestPeerLedgerCanonicalOrder(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	s := l.Sessions[firstID]
	a.NoError(s.Detach(h, c.last, false))
	s.Pool = Root{}
	s.Missing = true
	s.ReplacedBy = nextID
	z := *s
	z.ID, z.ReplacedBy, z.Missing = nextID, "", false
	l.Sessions[z.ID] = &z
	q := &Relationship{PairRevision: PairRevision{PairID: s.Pair()}}
	q.Remote = testIdentity(t)
	l.Peers[q.Remote] = q
	raw, err := l.Encode()
	a.NoError(err)
	defer clear(raw)
	a.Len(raw, 12+2236*2+188*2)
	left, right := raw[12:12+2236], raw[12+2236:12+2*2236]
	a.Negative(bytes.Compare(left[:1986], right[:1986]))
	// ASCII digits precede uppercase letters.
	entries := raw[12+2*2236:]
	a.Equal(nextID, ID(entries[:24]))
	a.Equal(firstID, ID(entries[188:188+24]))
	a.Equal(nextID, ID(entries[188+100:188+124]))
	a.Equal(byte(1), entries[188+67])
	decoded, err := Decode(l.Local, raw)
	a.NoError(err)
	defer decoded.Discard()
	a.True(decoded.Sessions[firstID].Missing)
	a.Equal(s.Remote, decoded.Sessions[nextID].Remote)
	for range 20 {
		again, err := l.Encode()
		a.NoError(err)
		a.True(bytes.Equal(raw, again))
		clear(again)
	}
	for _, cut := range [][3]int{
		{12, 12 + 2236, 2236},
		{12 + 2*2236, 12 + 2*2236 + 188, 188},
	} {
		i, j, n := cut[0], cut[1], cut[2]
		bad := bytes.Clone(raw)
		copy(bad[i:i+n], raw[j:j+n])
		_, err := Decode(l.Local, bad)
		a.ErrorIs(err, ErrLedger)
		copy(bad[j:j+n], raw[i:i+n])
		_, err = Decode(l.Local, bad)
		a.ErrorIs(err, ErrLedger)
		clear(bad)
	}
}

func TestRejectLedgerBytes(t *testing.T) {
	a := require.New(t)
	l, _, _ := testLedger(t)
	data, err := l.Encode()
	a.NoError(err)
	defer clear(data)
	reject := func(raw []byte) {
		t.Helper()
		value, err := Decode(l.Local, raw)
		a.Error(err)
		a.Nil(value)
	}
	for i := range len(data) {
		reject(data[:i])
	}
	reject(append(data, 0))
	const pair = 12 + 1986
	const s = 12 + 2236
	for at, value := range map[int]byte{
		0: 128, 8: 2, 9: 33, 10: 2, 11: 2, 12: 0, pair: 4, pair + 8: 0, pair + 57: 0,
		pair + 121: 2, pair + 129: 1, s: 'a', s + 24: 1, s + 25: 4, s + 64: 0, s + 65: 5,
		s + 66: 0, s + 67: 8, s + 68: 255, s + 76: 255, s + 84: 255, s + 92: 1, s + 100: 1,
	} {
		bad := bytes.Clone(data)
		bad[at] = value
		reject(bad)
		clear(bad)
	}
}

func FuzzPeerLedger(f *testing.F) {
	a := require.New(f)
	local, err := peercred.FromSeeds(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	a.NoError(err)
	defer local.Close()
	remote, err := peercred.FromSeeds(bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32))
	a.NoError(err)
	defer remote.Close()
	id := local.Identity()
	l := NewLedger(id)
	defer l.Discard()
	empty, err := l.Encode()
	a.NoError(err)
	f.Add(empty)
	b := Binding{Local: id, Remote: remote.Identity(), Version: 3, ID: firstID, Generation: Generation{1}}
	r := &Relationship{PairRevision: PairRevision{PairID: b.Pair()}}
	a.NoError(r.Install(r.PairRevision, Generation{}, b.Generation, makeRoot(5)))
	l.Peers[b.Remote] = r
	c, err := NewClock(start, 0)
	a.NoError(err)
	s, _, err := New(b, Dialer, false, c.last)
	a.NoError(err)
	l.Floor = c.last.UTC()
	l.Sessions[s.ID] = &Entry{Session: s, Pool: Root{2}}
	raw, err := l.Encode()
	a.NoError(err)
	f.Add(raw)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		a := require.New(t)
		d, err := Decode(id, data)
		if err != nil {
			a.Nil(d)
			return
		}
		defer d.Discard()
		a.True(ValidSize(len(data), len(d.Peers)))
		out, err := d.Encode()
		a.NoError(err)
		defer clear(out)
		a.True(bytes.Equal(data, out))
		d.Restart()
		a.NoError(d.Validate())
	})
}
