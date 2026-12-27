//go:build kamune_v3_integration

package peer

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

// Independently valid stored records. These fixtures deliberately
// disagree without asking a real match to supply peer trust.
func installPairs(t testing.TB, left, right brokerPeerFixture, same bool) {
	t.Helper()
	a := require.New(t)
	var gen peerstate.Generation
	var root peerstate.Root
	defer clear(root[:])
	for i, who := range []brokerPeerFixture{left, right} {
		other := []brokerPeerFixture{right, left}[i]
		if i == 0 || !same {
			_, err := rand.Read(gen[:])
			a.NoError(err)
			_, err = rand.Read(root[:])
			a.NoError(err)
		}
		pin, err := who.store.Pins.Commit(t.Context(), who.pin(t), other.id)
		a.NoError(err)
		a.NoError(who.store.Ledger.Apply(&pin, func(book *peerstate.Ledger) error {
			r := &peerstate.Relationship{}
			r.PairID = peerstate.PairID{Local: who.id, Remote: other.id, Version: peerstate.Version}
			if err := r.Install(r.PairRevision, peerstate.Generation{}, gen, root[:]); err != nil {
				return err
			}
			book.Peers[other.id] = r
			return nil
		}))
	}
}

type pairedJournal struct {
	ledgerPort
	apply     func(int, *peerstate.Ledger) error
	published func(int) error
	writes    int
}

func (j *pairedJournal) Apply(pin *peerpin.Revision, edit func(*peerstate.Ledger) error) error {
	if pin == nil {
		return j.ledgerPort.Apply(pin, edit)
	}
	j.writes++
	err := j.ledgerPort.Apply(pin, func(book *peerstate.Ledger) error {
		if err := edit(book); err != nil {
			return err
		}
		if j.apply != nil {
			return j.apply(j.writes, book)
		}
		return nil
	})
	if err == nil && j.published != nil {
		return j.published(j.writes)
	}
	return err
}

func (s *pairedSide) intercept(j *pairedJournal) {
	o := s.local.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	j.ledgerPort = o.port
	o.port = j
}

func TestBrokerNewMismatch(t *testing.T) {
	for _, what := range []string{"both refuse", "disable before refusal", "stale refusal", "superseded evidence", "missing consent"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			left, right := brokerPeerWithPairing(t, true), brokerPeerWithPairing(t, true)
			installPairs(t, left, right, false)
			d, l := newPairedWire(t, left, right)
			before := l.state(t).Peers[left.id]
			dialBefore := d.state(t).Peers[right.id]
			j := &pairedJournal{}
			j.published = func(n int) error {
				if n == 1 {
					switch what {
					case "superseded evidence":
						return l.changeEpoch(l.ctx, left.id)
					case "missing consent":
						l.route.Close()
					}
				}
				if n == 2 {
					switch what {
					case "disable before refusal":
						l.route.Close()
					case "stale refusal":
						return l.changeEpoch(l.ctx, left.id)
					}
				}
				return nil
			}
			l.intercept(j)
			x, y := exchangeNew(t, d, l)
			a.Error(x.err)
			a.Error(y.err)
			a.Zero(x.chat)
			a.Zero(y.chat)
			a.Equal(int32(1), l.calls.Load())
			a.Equal(int32(1), d.calls.Load())
			lbook, dbook := l.state(t), d.state(t)
			a.Empty(lbook.Sessions)
			a.Empty(dbook.Sessions)
			listen, dial := lbook.Peers[left.id], dbook.Peers[right.id]
			a.True(listen.Generation == before.Generation && dial.Generation == dialBefore.Generation)
			a.True(listen.Root == before.Root && dial.Root == dialBefore.Root)
			a.Zero(dial.Markers)
			a.Equal(what == "both refuse", dial.Suspended)
			a.True(listen.Suspended)
			a.Zero(listen.Markers)
			switch what {
			case "both refuse":
				a.ErrorIs(x.err, ErrOutcome)
				a.ErrorIs(y.err, ErrOutcome)
				a.Equal(before.Authority+1, listen.Authority)
				a.Equal(dialBefore.Authority+1, dial.Authority)
			case "superseded evidence":
				a.ErrorIs(y.err, ErrPairStale)
				a.Equal(before.Authority+1, listen.Authority)
			case "stale refusal":
				a.ErrorIs(y.err, ErrPairStale)
				a.Equal(before.Authority+2, listen.Authority)
			}
			l.idle(t)
			d.idle(t)
		})
	}
}

type newWriteFault struct {
	action  string
	side    role
	write   int
	lostAck bool
}

func newFaultCases(t *testing.T, run func(*testing.T, newWriteFault)) {
	t.Helper()
	for _, tc := range []newWriteFault{
		{action: "arm", side: dialer, write: 1},
		{action: "arm", side: listener, write: 1},
		{action: "cancel", side: dialer, write: 2},
		{action: "compare", side: dialer, write: 2},
		{action: "compare", side: listener, write: 2},
		{action: "suspend", side: dialer, write: 2},
		{action: "suspend", side: listener, write: 2},
		{action: "prepare", side: listener, write: 3},
		{action: "attach", side: dialer, write: 3},
		{action: "attach", side: listener, write: 4},
	} {
		side := "dial"
		if tc.side == listener {
			side = "listen"
		}
		for _, when := range []string{"before", "lost ack"} {
			t.Run(side+"/"+tc.action+"/"+when, func(t *testing.T) {
				tc.lostAck = when == "lost ack"
				run(t, tc)
			})
		}
	}
}

var errNewWrite = errors.New("paired New write fault")

func (tc newWriteFault) run(t *testing.T, self brokerPeerFixture) *peerstate.Ledger {
	t.Helper()
	a := require.New(t)
	other := brokerPeerWithPairing(t, true)
	installPairs(t, self, other, tc.action != "suspend")
	left, right := self, other
	if tc.side == listener {
		left, right = other, self
	}
	if tc.action == "attach" {
		// Keep a previously detached session, including its own pool.
		d, l := newPairedWire(t, right, left)
		x, y := exchangeNew(t, d, l)
		a.NoError(x.err)
		a.NoError(y.err)
		x.chat.Interrupt()
		y.chat.Interrupt()
	}
	d, l := newPairedWire(t, left, right)
	s := d
	if tc.side == listener {
		s = l
	}
	if tc.action == "cancel" {
		l.verify = refuseBrokerPeer
	}
	held := s.binding.prepare(t, s.route)
	before := s.state(t)
	j := &pairedJournal{}
	fail := func(n int) error {
		if n == tc.write {
			return errNewWrite
		}
		return nil
	}
	if tc.lostAck {
		j.published = fail
	} else {
		j.apply = func(n int, _ *peerstate.Ledger) error { return fail(n) }
	}
	s.intercept(j)
	x, y := exchangeNew(t, d, l)
	failed := x
	if tc.side == listener {
		failed = y
	}
	a.ErrorIs(failed.err, ErrOwnerUnavailable)
	a.ErrorIs(failed.err, errNewWrite)
	a.Zero(failed.chat)
	if tc.action != "attach" && (tc.side != dialer || tc.action != "compare") {
		a.Error(x.err)
		a.Error(y.err)
	}
	a.Equal(tc.write, j.writes)
	if tc.action == "arm" && tc.side == dialer {
		a.Equal(int32(1), d.wire.writes.Load())
		a.Zero(l.calls.Load())
	}
	if tc.side == listener && tc.action != "attach" {
		a.Equal(int32(2), l.wire.writes.Load())
	}
	s.idle(t)
	b := s.binding
	use, err := held.Take(b.a, b.ch, b.id)
	a.Error(err)
	a.True(use.RID == [32]byte{})
	_, err = self.SelectBrokerRoute(t.Context(), other.id, b.target, b.a, b.ch, b.id)
	a.ErrorIs(err, ErrOwnerUnavailable)
	after := s.state(t)
	r, prev := after.Peers[other.id], before.Peers[other.id]
	a.True(r.Root == prev.Root && r.Generation == prev.Generation && r.Number == prev.Number)
	a.Equal(tc.action == "suspend" && tc.lostAck, r.Suspended)
	if r.Suspended {
		a.Equal(prev.Authority+1, r.Authority)
	} else {
		a.Equal(prev.Authority, r.Authority)
	}
	a.Equal(tc.write == 1 && tc.lostAck || tc.write == 2 && !tc.lostAck, r.Markers[0] != 0)
	for id, entry := range before.Sessions {
		a.True(*entry == *after.Sessions[id] && entry.State == peerstate.Detached)
	}
	if tc.action == "attach" && tc.lostAck {
		a.Len(after.Sessions, len(before.Sessions)+1)
		for id, entry := range after.Sessions {
			if before.Sessions[id] != nil {
				continue
			}
			a.Equal(peerstate.Active, entry.State)
			a.EqualValues(1, entry.Owner)
			a.Equal(localRole(tc.side), entry.LastRole)
			a.True(entry.Generation == r.Generation && entry.Pool != (peerstate.Root{}))
			a.True(entry.Pool != r.Root)
			for _, old := range before.Sessions {
				a.True(entry.Pool != old.Pool)
			}
			a.True(entry.DenyFallback && entry.Created == entry.Attached && entry.Checkpoint == entry.Created)
			a.Zero(entry.Ended)
		}
	} else {
		a.Len(after.Sessions, len(before.Sessions))
	}
	return after
}

func TestBrokerNewJournalFailure(t *testing.T) {
	newFaultCases(t, func(t *testing.T, tc newWriteFault) {
		tc.run(t, brokerPeerExpecting(t, true, errNewWrite))
	})
}
