package peer

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func holdPairWrite(r records) *heldWrite {
	w := &heldWrite{carrier: r.wire, delivered: make(chan struct{}),
		result: make(chan error), closed: make(chan struct{})}
	r.wire = w
	return w
}

func TestPairConfirmationWhileWritingAuthorization(t *testing.T) {
	for _, name := range []string{"complete", "uncertain", "retired", "cancel", "timeout"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				left, right := pairTestPeers(t)
				left.book.budget = time.Second
				lo, hi := pairConnect(t, left, right, pairingCases()[0], pairPipes)
				x, y := selectBoth(t, lo, hi, establishPair, false)
				transmitPair(t, approvePair(t, y), lo)
				w := holdPairWrite(lo)
				sent := asyncSend(approvePair(t, x).send)
				_, err := hi.read(false)
				a.NoError(err)
				<-w.delivered
				a.Len(y.candidate.root, 64)
				a.Nil(x.candidate.root)
				confirm, err := y.confirm()
				a.NoError(err)
				read := asyncSend(func() error { _, err := lo.read(false); return err })
				a.NoError(confirm.send())
				synctest.Wait()
				select {
				case <-read:
					t.Fatal("accepted confirmation before the write completed")
				default:
				}
				switch name {
				case "complete":
					w.result <- nil
					a.NoError(<-sent)
					a.NoError(<-read)
					lo.wire = w.carrier
					a.True(x.remoteSeen)
					a.False(x.localSent)
					confirmOne(t, x, y)
					a.NoError(x.commit())
					a.NoError(y.commit())
					a.Equal(left.commits[0].root, right.commits[0].root)
					return
				case "uncertain":
					w.result <- io.ErrShortWrite
				case "retired":
					lo.interrupt()
				case "cancel":
					_, err := x.cancel()
					a.NoError(err)
				case "timeout":
					time.Sleep(time.Second)
				}
				if name == "cancel" || name == "timeout" {
					// Cancellation and the deadline wake the reader even
					// when the carrier still has not returned its result.
					a.ErrorIs(<-read, ErrPairStale)
					w.result <- nil
					a.ErrorIs(<-sent, ErrPairStale)
					lo.wire = w.carrier
					checkChat(t, lo, hi)
				} else {
					a.Error(<-sent)
					a.ErrorIs(<-read, ErrRetired)
					a.Nil(lo.exporter)
				}
				a.False(x.remoteSeen)
				a.Nil(x.candidate.root)
				a.Nil(lo.pair.slot.selected)
				a.Empty(left.commits)
			})
		})
	}
}

func TestPairUncertainLastConfirmation(t *testing.T) {
	a := require.New(t)
	left, right := pairTestPeers(t)
	lo, hi := pairConnect(t, left, right, pairingCases()[1], pairPipes)
	x, y := selectBoth(t, lo, hi, establishPair, true)
	proveBoth(t, x, y)
	confirmOne(t, y, x)
	snapshot := x.candidate.root
	last, err := x.confirm()
	a.NoError(err)
	w := holdPairWrite(lo)
	sent := asyncSend(last.send)
	_, err = hi.read(false)
	a.NoError(err)
	<-w.delivered
	a.ErrorIs(x.commit(), ErrPairState)
	a.NoError(y.commit())
	w.result <- io.ErrShortWrite
	a.ErrorIs(<-sent, io.ErrShortWrite)
	a.Nil(lo.exporter)
	a.False(x.mutual())
	a.Equal(make([]byte, 64), snapshot)
	a.Empty(left.commits)
	a.Len(right.commits, 1)
}

func TestPairDeadlineAndFreshStart(t *testing.T) {
	for _, after := range []time.Duration{-1, 0, 1} {
		synctest.Test(t, func(t *testing.T) {
			a := require.New(t)
			left, right := pairTestPeers(t)
			left.book.budget = time.Second
			lo, hi := pairConnect(t, left, right, pairingCases()[0], pairPipes)
			x, y := selectBoth(t, lo, hi, establishPair, true)
			proveBoth(t, x, y)
			confirmBoth(t, x, y)
			before := left.start(t)
			// Exercise synchronous deadline enforcement even when the
			// timer callback itself does not run.
			a.True(x.timer.Stop())
			time.Sleep(time.Second + after)
			if after < 0 {
				a.NoError(x.commit())
				a.Len(left.commits, 1)
				return
			}
			fresh := left.start(t)
			a.ErrorIs(x.commit(), context.DeadlineExceeded)
			a.ErrorIs(x.err, context.DeadlineExceeded)
			a.Empty(left.commits)
			a.Greater(fresh.pair.revision, before.pair.revision)
			a.Nil(x.candidate.root)
			checkChat(t, lo, hi)
		})
	}
}

func TestPairCancelDuringPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		left, right := pairTestPeers(t)
		lo, hi := pairConnect(t, left, right, pairingCases()[0], pairPipes)
		x, y := selectBoth(t, lo, hi, establishPair, true)
		proveBoth(t, x, y)
		confirmBoth(t, x, y)
		entered, resume := make(chan struct{}), make(chan struct{})
		left.before = func() { close(entered); <-resume }
		saved := asyncSend(x.commit)
		<-entered
		// A goroutine blocked on a mutex cannot satisfy synctest.Wait.
		// Observe the held transaction lock directly and signal entry.
		attempted := make(chan struct{})
		cancel := asyncSend(func() error {
			if left.book.mu.TryLock() {
				left.book.mu.Unlock()
				close(attempted)
				return ErrState
			}
			close(attempted)
			_, err := x.cancel()
			return err
		})
		<-attempted
		select {
		case <-cancel:
			t.Fatal("cancellation escaped the transaction")
		default:
		}
		close(resume)
		a.NoError(<-saved)
		a.ErrorIs(<-cancel, ErrPairStale)
		a.NoError(x.err)
		a.Len(left.commits, 1)
		a.NoError(y.commit())
		a.Equal(left.commits[0].root, right.commits[0].root)
	})
}

type blockedPairClose struct {
	carrier
	entered chan struct{}
	resume  chan struct{}
}

func (c *blockedPairClose) Close() error {
	close(c.entered)
	<-c.resume
	return c.carrier.Close()
}

func TestPairRetirementPrecedesBlockingClose(t *testing.T) {
	for _, mutual := range []bool{false, true} {
		a := require.New(t)
		left, right := pairTestPeers(t)
		lo, hi := pairConnect(t, left, right, pairingCases()[0], pairPipes)
		x, y := selectBoth(t, lo, hi, establishPair, true)
		proveBoth(t, x, y)
		if mutual {
			confirmBoth(t, x, y)
		}
		w := &blockedPairClose{lo.wire, make(chan struct{}), make(chan struct{})}
		lo.wire = w
		retired := asyncSend(func() error { lo.interrupt(); return nil })
		<-w.entered
		if mutual {
			a.NoError(x.commit())
			a.Len(left.commits, 1)
			a.False(left.commits[0].associate)
		} else {
			a.ErrorIs(x.err, ErrRetired)
			a.Nil(x.candidate.root)
			a.Empty(left.commits)
		}
		a.Nil(lo.pair.slot.selected)
		close(w.resume)
		a.NoError(<-retired)
		hi.interrupt()
	}
}

func TestSessionEndIsRetirementTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		dial, _ := confirmedNew(t, t.Context())
		left, _ := pipe(t)
		w := &blockedPairClose{stream{left}, make(chan struct{}), make(chan struct{})}
		r, owner := install(t, dial, w)
		end := time.Now()
		cleanup := r.invalidate()
		select {
		case <-owner.done:
		default:
			t.Fatal("checkpoint gate open after retirement")
		}
		time.Sleep(5 * time.Minute)
		stopped := asyncSend(func() error { cleanup(); return nil })
		<-w.entered
		a.Equal(1, owner.releases)
		a.Equal(end, owner.end)
		time.Sleep(time.Hour)
		close(w.resume)
		a.NoError(<-stopped)
		a.Equal(end, owner.end)
	})
}
