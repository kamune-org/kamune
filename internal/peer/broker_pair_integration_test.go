//go:build kamune_v3_integration

package peer

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/peerstate"
)

func brokerPairPipe(t *testing.T, variant string) (*brokerPeerExchange, BrokerChat, BrokerChat) {
	t.Helper()
	a := require.New(t)
	x := brokerStreamPair(t, variant)
	left, right := x.exchange(t, variant)
	t.Cleanup(left.chat.Interrupt)
	t.Cleanup(right.chat.Interrupt)
	a.NoError(left.err)
	a.NoError(right.err)
	a.True(left.chat.SameSession(right.chat))
	a.True(left.chat.r.attached.firstChat())
	a.True(right.chat.r.attached.firstChat())
	return x, left.chat, right.chat
}

func brokerPairStep(t *testing.T, from, to BrokerChat, w PairAction) PairAction {
	t.Helper()
	a := require.New(t)
	a.True(w.HasWrite())
	sent := asyncSend(func() error { return from.SendPair(w) })
	ev, err := to.ReadEvent(true)
	a.NoError(err)
	a.NoError(<-sent)
	a.Nil(ev.Data)
	a.Nil(ev.Signed)
	a.NotNil(ev.Pair.step)
	return ev.Pair
}

func brokerPairMessage(t *testing.T, from, to BrokerChat) {
	t.Helper()
	a := require.New(t)
	sent := asyncSend(func() error { return from.Send([]byte("still chat")) })
	ev, err := to.Next()
	a.NoError(err)
	a.NoError(<-sent)
	a.Zero(ev.Pair)
	a.Equal("still chat", string(ev.Data))
}

func TestBrokerPeerPairLocalMode(t *testing.T) {
	for _, role := range []string{"pair dial", "pair listen"} {
		t.Run(role, func(t *testing.T) {
			a := require.New(t)
			x, enabled, ordinary := brokerPairPipe(t, role)
			if role == "pair listen" {
				enabled, ordinary = ordinary, enabled
			}
			a.NotNil(enabled.r.pair)
			a.Nil(ordinary.r.pair)
			_, err := ordinary.AskToPair()
			a.ErrorIs(err, ErrPairState)
			_, err = enabled.Receive()
			a.ErrorIs(err, ErrPairState)
			action, err := enabled.AskToPair()
			a.NoError(err)
			a.True(action.HasAttempt())
			a.ErrorIs(ordinary.SendPair(action), ErrPairState)
			sent := asyncSend(func() error { return enabled.SendPair(action) })
			_, err = ordinary.Receive()
			a.ErrorIs(err, ErrPairState)
			a.NoError(<-sent)
			brokerPairMessage(t, enabled, ordinary)
			brokerPairMessage(t, ordinary, enabled)
			for _, p := range []brokerPeerFixture{x.left, x.right} {
				state := localState(t, p.peers.owner)
				for _, r := range state.Peers {
					a.True(r.Generation == (peerstate.Generation{}) && r.Root == (peerstate.Root{}))
				}
			}
		})
	}
}

func TestBrokerCrossedPairRequestBeforeWrite(t *testing.T) {
	a := require.New(t)
	_, lo, hi := brokerPairPipe(t, "pair")
	if lo.r.pair.position == pairHi {
		lo, hi = hi, lo
	}
	request, err := hi.AskToPair()
	a.NoError(err)
	a.False(hi.JoinedPairRequest(request))
	proposal, err := lo.AskToPair()
	a.NoError(err)
	incoming := brokerPairStep(t, lo, hi, proposal)
	a.Equal(PairEnded, request.Stage())
	a.True(hi.JoinedPairRequest(request))
	a.False(lo.JoinedPairRequest(request))
	a.False(hi.JoinedPairRequest(incoming))
	a.ErrorIs(hi.SendPair(request), ErrPairStale)
	_, err = hi.CancelPair(request)
	a.ErrorIs(err, ErrPairStale)
	prompt, err := hi.PairPrompt(incoming)
	a.NoError(err)
	again, err := hi.AskToPair()
	a.NoError(err)
	a.True(again.SameAttempt(incoming))
	a.False(again.HasWrite())
	_, err = hi.PairPrompt(again)
	a.ErrorIs(err, ErrPairState)
	decline, err := hi.DecidePair(prompt, false)
	a.NoError(err)
	a.False(hi.JoinedPairRequest(request))
	a.Equal(PairDeclined, brokerPairStep(t, hi, lo, decline).Result())
	brokerPairMessage(t, hi, lo)
}

func TestBrokerPeerPairActions(t *testing.T) {
	a := require.New(t)
	var none BrokerChat
	_, err := none.AskToPair()
	a.ErrorIs(err, ErrPairState)
	_, err = none.Next()
	a.ErrorIs(err, ErrRetired)
	_, lo, hi := brokerPairPipe(t, "pair")
	if lo.r.pair.position == pairHi {
		lo, hi = hi, lo
	}
	var empty PairAction
	a.ErrorIs(lo.SendPair(empty), ErrPairState)
	a.ErrorIs(lo.CommitPair(empty), ErrPairState)
	_, err = hi.DecidePair(PairPrompt{}, true)
	a.ErrorIs(err, ErrPairState)
	req, err := hi.AskToPair()
	a.NoError(err)
	_, err = hi.PairPrompt(req)
	a.ErrorIs(err, ErrPairState)
	proposal := brokerPairStep(t, hi, lo, req)
	_, err = lo.PairPrompt(proposal)
	a.ErrorIs(err, ErrPairState)
	a.ErrorIs(lo.SendPair(req), ErrPairState)
	accepted := brokerPairStep(t, lo, hi, proposal)
	a.True(accepted.HasAttempt())
	a.False(accepted.SameAttempt(req))
	a.False(accepted.HasWrite())
	_, err = hi.CancelPair(req)
	a.ErrorIs(err, ErrPairStale)
	_, err = lo.PairPrompt(accepted)
	a.ErrorIs(err, ErrPairState)
	a.ErrorIs(lo.SendPair(proposal), ErrPairStale)
	_, err = lo.ConfirmPair(proposal)
	a.ErrorIs(err, ErrPairState)
	a.ErrorIs(hi.CommitPair(accepted), ErrPairState)
	joined, err := hi.AskToPair()
	a.NoError(err)
	a.True(joined.SameAttempt(accepted))
	a.False(joined.HasWrite())
	prompt, err := hi.PairPrompt(accepted)
	a.NoError(err)
	_, err = lo.DecidePair(prompt, true)
	a.ErrorIs(err, ErrPairState)
	_, err = hi.PairPrompt(joined)
	a.ErrorIs(err, ErrPairState)
	auth, err := hi.DecidePair(prompt, true)
	a.NoError(err)
	_, err = hi.DecidePair(prompt, false)
	a.ErrorIs(err, ErrPairState)
	for _, v := range []any{prompt, &prompt, auth, &auth, accepted, BrokerEvent{Data: []byte("hidden"), Pair: auth}} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", v))
		a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
		data, err := json.Marshal(v)
		a.NoError(err)
		a.Equal(`"[redacted]"`, string(data))
	}
	a.True(brokerPairStep(t, hi, lo, auth).SameAttempt(proposal))
	_, err = hi.ConfirmPair(accepted)
	a.ErrorIs(err, ErrPairState)
	brokerPairMessage(t, hi, lo)
	other, err := lo.PairPrompt(proposal)
	a.NoError(err)
	declined, err := lo.DecidePair(other, false)
	a.NoError(err)
	a.False(declined.HasAttempt())
	outcome := brokerPairStep(t, lo, hi, declined)
	a.Equal(PairDeclined, outcome.Result())
	a.False(outcome.HasAttempt())
	a.False(outcome.HasWrite())
	a.ErrorIs(lo.SendPair(declined), ErrPairStale)
	_, err = hi.CancelPair(accepted)
	a.ErrorIs(err, ErrPairRefused)
	brokerPairMessage(t, lo, hi)
}

func TestBrokerPeerPairDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		x, lo, hi := brokerPairPipe(t, "pair")
		if lo.r.pair.position == pairHi {
			lo, hi = hi, lo
		}
		req, err := hi.AskToPair()
		a.NoError(err)
		proposal := brokerPairStep(t, hi, lo, req)
		time.Sleep(25 * time.Second)
		selected := brokerPairStep(t, lo, hi, proposal)
		q, err := hi.PairPrompt(selected)
		a.NoError(err)
		time.Sleep(35*time.Second - time.Nanosecond)
		repeat, err := hi.AskToPair()
		a.NoError(err)
		a.True(repeat.SameAttempt(selected))
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		_, err = hi.DecidePair(q, true)
		a.ErrorIs(err, context.DeadlineExceeded)
		_, err = lo.PairPrompt(proposal)
		a.ErrorIs(err, context.DeadlineExceeded)
		for _, c := range []BrokerChat{lo, hi} {
			_, err = c.AskToPair()
			a.ErrorIs(err, ErrPairStale)
		}
		brokerPairMessage(t, lo, hi)
		for _, p := range []brokerPeerFixture{x.left, x.right} {
			for _, r := range localState(t, p.peers.owner).Peers {
				a.True(r.Root == (peerstate.Root{}))
			}
		}
	})
}

func TestBrokerPeerPairSingleReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		_, left, right := brokerPairPipe(t, "pair")
		reading := asyncSend(func() error { _, err := left.Next(); return err })
		synctest.Wait()
		copyOfLeft := left
		_, err := copyOfLeft.ReadEvent(true)
		a.ErrorIs(err, ErrState)
		left.Interrupt()
		a.Error(<-reading)
		pending, err := right.AskToPair()
		a.NoError(err)
		a.Error(right.SendPair(pending))
		a.ErrorIs(right.Send([]byte("retired")), ErrRetired)
		a.Error(right.CommitPair(pending))
	})
}

func TestBrokerChatInspection(t *testing.T) {
	a := require.New(t)
	_, left, right := brokerPairPipe(t, "pair")
	operation(t, left.r, right.r, capabilities, []byte{65}, ErrCapabilities)
	announce(t, right.r, left.r, advertisement{})
	view, err := right.Capabilities()
	a.NoError(err)
	a.Equal(Capabilities{Local: []Capability{}, RemoteSpent: true}, view)

	// Even with evidence requested, a rejected frame returns no event.
	raw, err := left.r.out.prepare(left.r.local, chat, []byte("rejected"), time.Now())
	a.NoError(err)
	wire, err := left.r.out.seal(raw)
	a.NoError(err)
	wire[len(wire)-1] ^= 1
	sent := asyncSend(func() error { return writeFrame(left.r.wire, wire) })
	event, err := right.ReadEvent(true)
	a.ErrorIs(err, ErrRecordAuth)
	a.Zero(event)
	a.NoError(<-sent)
	view, err = right.Capabilities()
	a.ErrorIs(err, ErrRetired)
	a.Zero(view)
}

func TestBrokerPeerPairBlockedWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		x, left, right := brokerPairPipe(t, "pair")
		w, err := left.AskToPair()
		a.NoError(err)
		sent := asyncSend(func() error { return left.SendPair(w) })
		synctest.Wait()
		a.True(w.step.send.writing)
		time.Sleep(time.Minute)
		synctest.Wait()
		_, err = left.PairPrompt(w)
		a.ErrorIs(err, context.DeadlineExceeded)
		a.NoError(x.left.Close())
		a.Error(<-sent)
		a.ErrorIs(left.Send([]byte("stopped")), ErrRetired)
		_, err = right.Next()
		a.Error(err)
		a.NotErrorIs(err, ErrPeerClose)
		for _, p := range []brokerPeerFixture{x.left, x.right} {
			for _, r := range localState(t, p.peers.owner).Peers {
				a.True(r.Root == (peerstate.Root{}))
			}
		}
	})
}
