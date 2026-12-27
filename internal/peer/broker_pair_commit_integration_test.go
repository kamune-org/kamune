//go:build kamune_v3_integration

package peer

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerpin"
	"github.com/kamune-org/kamune/internal/peerstate"
)

func mutualBrokerPair(t *testing.T, first, second V3TestBrokerChat) (V3TestPairAction, V3TestPairAction) {
	t.Helper()
	a := require.New(t)
	peers := [2]V3TestBrokerChat{first, second}
	var steps [2]V3TestPairAction
	var lo int
	if first.r.pair.position == pairHi {
		lo = 1
	}
	proposal, err := peers[lo].AskToPair()
	a.NoError(err)
	steps[lo] = proposal
	steps[1-lo] = brokerPairStep(t, peers[lo], peers[1-lo], proposal)
	for i, c := range peers {
		prompt, err := c.PairPrompt(steps[i])
		a.NoError(err)
		auth, err := c.DecidePair(prompt, true)
		a.NoError(err)
		seen := brokerPairStep(t, c, peers[1-i], auth)
		a.True(seen.SameAttempt(steps[1-i]))
	}
	for i, c := range peers {
		confirm, err := c.ConfirmPair(steps[i])
		a.NoError(err)
		seen := brokerPairStep(t, c, peers[1-i], confirm)
		a.True(seen.SameAttempt(steps[1-i]))
	}
	return steps[0], steps[1]
}

// Keep the real transaction and delay or lose only its acknowledgement.
// Run the hook once so checkpoints and detach cannot signal it again.
type brokerPairJournal struct {
	ledgerPort
	before error
	ack    func() error
	once   sync.Once
}

func (j *brokerPairJournal) Apply(pin *peerpin.Revision, edit func(*peerstate.Ledger) error) error {
	var pairing bool
	err := j.ledgerPort.Apply(pin, func(l *peerstate.Ledger) error {
		if err := edit(l); err != nil {
			return err
		}
		if pin != nil {
			r := l.Peers[pin.Identity]
			pairing = r != nil && r.Generation != (peerstate.Generation{})
		}
		if pairing {
			return j.before
		}
		return nil
	})
	if err == nil && pairing && j.ack != nil {
		j.once.Do(func() { err = j.ack() })
	}
	return err
}

func (p brokerPeerFixture) journal(j *brokerPairJournal) {
	o := p.peers.owner
	o.book.mu.Lock()
	defer o.book.mu.Unlock()
	j.ledgerPort = o.port
	o.port = j
}

func TestBrokerPeerPairPublication(t *testing.T) {
	for _, what := range []string{"canceled", "shutdown", "committed", "revoked"} {
		t.Run(what, func(t *testing.T) {
			a := require.New(t)
			x, left, right := brokerPairPipe(t, "pair")
			first, second := mutualBrokerPair(t, left, right)
			o := x.left.peers.owner
			pin := x.left.pin(t)
			before := localState(t, o).Peers[pin.Identity]
			a.True(before.Root == (peerstate.Root{}))
			switch what {
			case "canceled":
				action, err := left.CancelPair(first)
				a.NoError(err)
				a.ErrorIs(left.CommitPair(first), context.Canceled)
				reply := brokerPairStep(t, left, right, action)
				a.Equal(V3TestPairCanceled, reply.Result())
				a.ErrorIs(right.CommitPair(second), ErrPairRefused)
				brokerPairMessage(t, left, right)
			case "shutdown":
				a.NoError(x.left.Close())
				a.Error(left.CommitPair(first))
				a.Error(left.Send([]byte("closed")))
			case "revoked":
				a.NoError(o.revoke(pin, before.PairRevision))
				a.Error(left.CommitPair(first))
				a.ErrorIs(left.Send([]byte("closed")), ErrRetired)
			case "committed":
				reached, resume := make(chan struct{}), make(chan struct{})
				release := sync.OnceFunc(func() { close(resume) })
				defer release()
				x.left.journal(&brokerPairJournal{ack: func() error { close(reached); <-resume; return nil }})
				saved := asyncSend(func() error { return left.CommitPair(first) })
				select {
				case <-reached:
				case err := <-saved:
					t.Fatalf("no pairing transaction: %v", err)
				}
				started := make(chan struct{})
				canceled := asyncSend(func() error {
					if o.book.mu.TryLock() {
						o.book.mu.Unlock()
						close(started)
						return ErrState
					}
					close(started)
					_, err := left.CancelPair(first)
					return err
				})
				<-started
				release()
				a.NoError(<-saved)
				a.ErrorIs(<-canceled, ErrPairStale)
				a.ErrorIs(left.CommitPair(first), ErrPairStale)
				a.NoError(right.CommitPair(second))
				other := localState(t, x.right.peers.owner).Peers[x.left.id]
				after := localState(t, o).Peers[pin.Identity]
				a.True(after.Root != (peerstate.Root{}) && after.Root == other.Root)
				a.True(after.Generation == other.Generation)
				brokerPairMessage(t, right, left)
				return
			}
			a.True(localState(t, o).Peers[pin.Identity].Root == (peerstate.Root{}))
			a.True(x.left.pin(t) == pin)
		})
	}
}
