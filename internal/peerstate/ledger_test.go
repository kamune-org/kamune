package peerstate

import (
	"encoding/base32"
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/pkg/attest"
)

func testLedger(t *testing.T) (*Ledger, *Clock, Handle) {
	t.Helper()
	a := require.New(t)
	c, s, h, _ := active(t)
	l := NewLedger(s.Local)
	r := &Relationship{PairRevision: PairRevision{PairID: s.Pair()}}
	a.NoError(r.Install(r.PairRevision, Generation{}, s.Generation, makeRoot(3)))
	l.Peers[r.Remote] = r
	l.Sessions[s.ID] = &Entry{Session: s, Pool: Root{4}}
	l.Floor = c.last.UTC()
	a.NoError(l.Validate())
	t.Cleanup(l.Discard)
	return l, c, h
}

func testID(n int) ID {
	var data [15]byte
	binary.BigEndian.PutUint64(data[7:], uint64(n))
	return ID(base32.StdEncoding.EncodeToString(data[:]))
}

func TestStagedLedger(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	original := l.Sessions[firstID]
	r := l.Peers[original.Remote]
	check := arm(t, r)
	next := l.Clone()
	s := next.Sessions[firstID]
	p := next.Peers[s.Remote]
	a.NotSame(original, s)
	a.NotSame(r, p)
	a.True(s.Owns(h))
	a.NoError(s.Detach(h, observe(t, c, time.Second), false))
	next.Floor = c.last.UTC()
	compare(t, p, check, Generation{}, false, Disagreement)
	a.NoError(next.Validate())
	a.True(original.Owns(h))
	a.True(r.Automatic(r.PairRevision))
	a.NotEqual(next.Floor, l.Floor)
	a.NoError(r.Cancel(check))
	next.Discard()
	a.True(*s == (Entry{}))
	a.True(*p == (Relationship{}))
	a.NoError(l.Validate())
	a.True(r.Root != (Root{}))
	a.True(original.Pool != (Root{}))
	a.ErrorIs(next.Validate(), ErrLedger)
}

func TestOnlyAvailableGenerations(t *testing.T) {
	a := require.New(t)
	l, _, _ := testLedger(t)
	s := l.Sessions[firstID]
	r := l.Peers[s.Remote]
	old := r.Generation
	a.ErrorIs(l.CheckGeneration(s.Pair(), old, Generation{}), ErrGeneration)
	a.ErrorIs(l.CheckGeneration(s.Pair(), Generation{}, old), ErrGeneration)
	a.ErrorIs(l.CheckGeneration(s.Pair(), Generation{9}, Generation{9}), ErrGeneration)
	a.NoError(l.CheckGeneration(s.Pair(), Generation{9}, old))
	compare(t, r, arm(t, r), Generation{9}, true, Disagreement)
	a.NoError(r.Install(r.PairRevision, Generation{9}, Generation{7}, makeRoot(5)))
	a.ErrorIs(l.Validate(), ErrLedger)
	s.Invalidated = true
	a.ErrorIs(l.Validate(), ErrLedger)
	s.Pool = Root{}
	a.NoError(l.Validate())
	a.ErrorIs(l.CheckGeneration(s.Pair(), old, Generation{}), ErrGeneration)
	a.ErrorIs(l.CheckGeneration(s.Pair(), Generation{7}, Generation{}), ErrGeneration)
	other := s.Pair()
	other.Remote = testIdentity(t)
	a.NoError(l.CheckGeneration(other, old, Generation{}))
	a.ErrorIs(l.CheckGeneration(other, old, old), ErrGeneration)
	other.Local = other.Remote
	a.ErrorIs(l.CheckGeneration(other, old, Generation{}), ErrPair)
	// Removing the last ownership evidence in this test leaves no
	// collision history. The owner still draws fresh randomness.
	delete(l.Sessions, firstID)
	a.NoError(l.CheckGeneration(s.Pair(), old, Generation{}))
}

func TestReplacementGraph(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	s := l.Sessions[firstID]
	a.NoError(s.Detach(h, c.last, false))
	s.Pool = Root{}
	s.ReplacedBy = nextID
	a.NoError(l.Validate())
	a.Len(l.Occupied(), 2)
	s.DenyFallback = true
	a.ErrorIs(l.Validate(), ErrLedger)
	s.DenyFallback = false
	s.Pool = Root{2}
	a.ErrorIs(l.Validate(), ErrLedger)
	s.Pool = Root{}
	b := *s
	b.ID, b.ReplacedBy = nextID, testID(1)
	l.Sessions[b.ID] = &b
	a.NoError(l.Validate())
	a.Len(l.Occupied(), 3)
	z := b
	z.ID, z.ReplacedBy = b.ReplacedBy, ""
	l.Sessions[z.ID] = &z
	a.NoError(l.Validate())
	a.Len(l.Occupied(), 3)
	z.ReplacedBy = s.ID
	a.ErrorIs(l.Validate(), ErrLedger)
	z.ReplacedBy = b.ID
	a.ErrorIs(l.Validate(), ErrLedger)
	z.ReplacedBy = ""
	s.Ended = observe(t, c, time.Hour)
	l.Floor = c.last.UTC()
	a.ErrorIs(l.Validate(), ErrLedger)
	s.Ended = s.Created
	b.Remote = testIdentity(t)
	a.ErrorIs(l.Validate(), ErrLedger)
	r := *l.Peers[s.Remote]
	r.Remote = b.Remote
	l.Peers[b.Remote] = &r
	a.ErrorIs(l.Validate(), ErrLedger)
	b.Remote = s.Remote
	a.NoError(l.Validate())
}

func TestSessionCapacityIncludesLostDestination(t *testing.T) {
	a := require.New(t)
	l, c, h := testLedger(t)
	s := l.Sessions[firstID]
	a.NoError(s.Detach(h, c.last, false))
	s.Pool = Root{}
	s.ReplacedBy = nextID
	for i := range SessionLimit - 2 {
		record := *s
		record.ID, record.ReplacedBy = testID(i), ""
		l.Sessions[record.ID] = &record
	}
	a.NoError(l.Validate())
	a.Len(l.Occupied(), SessionLimit)
	last := *s
	last.ID, last.ReplacedBy = testID(SessionLimit), ""
	l.Sessions[last.ID] = &last
	a.ErrorIs(l.Validate(), ErrCapacity)
	delete(l.Sessions, last.ID)
	last.ID = nextID
	l.Sessions[nextID] = &last
	a.NoError(l.Validate())
	a.Len(l.Occupied(), SessionLimit)
	extra := last
	extra.ID = testID(SessionLimit)
	l.Sessions[extra.ID] = &extra
	a.ErrorIs(l.Validate(), ErrCapacity)
}

func TestInvalidLedger(t *testing.T) {
	l, _, _ := testLedger(t)
	for name, mutate := range map[string]func(*Ledger, *Entry){
		"missing relation":    func(l *Ledger, s *Entry) { delete(l.Peers, s.Remote) },
		"wrong local":         func(l *Ledger, s *Entry) { l.Local = s.Remote },
		"wrong remote":        func(l *Ledger, s *Entry) { l.Peers[s.Remote].Remote = s.Local },
		"invalid revision":    func(l *Ledger, s *Entry) { l.Peers[s.Remote].Number = 0 },
		"nil pair":            func(l *Ledger, s *Entry) { l.Peers[s.Remote] = nil },
		"nil entry":           func(l *Ledger, s *Entry) { l.Sessions[s.ID] = nil },
		"wrong ID":            func(_ *Ledger, s *Entry) { s.ID = nextID },
		"zero local":          func(l *Ledger, _ *Entry) { l.Local = attest.PublicIdentity{} },
		"negative floor":      func(l *Ledger, _ *Entry) { l.Floor = -1 },
		"future activity":     func(l *Ledger, _ *Entry) { l.Floor-- },
		"missing association": func(_ *Ledger, s *Entry) { s.Generation = Generation{} },
		"revoked current":     func(_ *Ledger, s *Entry) { s.Invalidated = true; s.Pool = Root{} },
		"closed pool":         func(_ *Ledger, s *Entry) { s.State = Closed },
		"missing pool owner":  func(_ *Ledger, s *Entry) { s.State = Unclean; s.Missing = true },
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			bad := l.Clone()
			defer bad.Discard()
			mutate(bad, bad.Sessions[firstID])
			raw, err := bad.Encode()
			a.Error(err)
			a.Nil(raw)
		})
	}
}
