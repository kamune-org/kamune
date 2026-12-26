package peer

import (
	"io"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

// Make the advertised frame visible to the remote peer before the
// local driver knows whether its write has succeeded.
type heldWrite struct {
	carrier
	delivered chan struct{}
	result    chan error
	closed    chan struct{}
	stop      sync.Once
}

func (w *heldWrite) writeFrame(raw []byte) (int, error) {
	n, err := w.carrier.writeFrame(raw)
	if err != nil {
		return n, err
	}
	close(w.delivered)
	select {
	case err := <-w.result:
		return n, err
	case <-w.closed:
		return n, io.ErrClosedPipe
	}
}

func (w *heldWrite) Close() error {
	w.stop.Do(func() { close(w.closed) })
	return w.carrier.Close()
}

func TestImmediateExtensionBeforeWriteReturn(t *testing.T) {
	for _, name := range []string{"complete", "uncertain", "revoked"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := require.New(t)
				dial, listen := confirmedNew(t, t.Context())
				l, r := pipe(t)
				w := &heldWrite{carrier: stream{l}, delivered: make(chan struct{}),
					result: make(chan error), closed: make(chan struct{})}
				c, owner := install(t, dial, w)
				s, _ := install(t, listen, stream{r})
				list := advertisement{{board, []uint16{1}}}
				posted := asyncSend(func() error { return c.advertise(list, testCatalog(list)) })
				_, err := s.read(true)
				a.NoError(err)
				<-w.delivered
				// The inbound advertisement and chat can complete while
				// the outbound advertisement is still pending.
				announce(t, s, c, list)
				checkChat(t, s, c)
				a.Nil(installed(t, c).local)
				a.Nil(installed(t, c).selected)
				msg := extension{id: board, version: 1, kind: 1, payload: []byte{42}}
				sent := asyncSend(func() error { return s.sendExtension(msg) })
				type result struct {
					rec record
					err error
				}
				read := make(chan result, 1)
				go func() { rec, err := c.read(true); read <- result{rec, err} }()
				a.NoError(<-sent)
				synctest.Wait()
				select {
				case <-read:
					t.Fatal("extension escaped before write completion")
				default:
				}
				switch name {
				case "complete":
					w.result <- nil
					a.NoError(<-posted)
					got := <-read
					a.NoError(got.err)
					a.EqualValues(3, got.rec.metadata.Sequence)
					a.Equal(&msg, got.rec.extension)
					a.EqualValues(1, installed(t, c).selected[board])
					return
				case "uncertain":
					w.result <- io.ErrShortWrite
				case "revoked":
					owner.revoke()
				}
				a.Error(<-posted)
				got := <-read
				a.ErrorIs(got.err, ErrRetired)
				a.Zero(got.rec)
				_, err = c.features()
				a.ErrorIs(err, ErrRetired)
				a.Zero(c.discovery)
				a.Equal(interrupted, owner.reason)
			})
		})
	}
}

func TestContinuationStartsWithoutAdvertisements(t *testing.T) {
	a := require.New(t)
	alice, bob := freshKey(t), freshKey(t)
	l, r := testPolicy(alice, bob.Identity()), testPolicy(bob, alice.Identity())
	req := request{mode: continueOnly, id: exampleID, generation: generation{1}}
	result := decision{outcome: continued, generation: req.generation}
	for _, version := range []uint16{1, 3} {
		dial, listen := confirmed(t, t.Context(), l, r, req, result)
		left, right := pipe(t)
		c, _ := install(t, dial, stream{left})
		s, _ := install(t, listen, stream{right})
		a.Zero(installed(t, c))
		a.Zero(installed(t, s))
		a.ErrorIs(c.sendExtension(extension{id: board, version: 1, kind: 1}), ErrUnselected)
		list := advertisement{{board, []uint16{version}}}
		announce(t, c, s, list)
		announce(t, s, c, list)
		a.Equal(version, installed(t, c).selected[board])
		a.Equal(version, installed(t, s).selected[board])
		c.interrupt()
		s.interrupt()
		a.Zero(c.discovery)
		a.Zero(s.discovery)
		l, r = r, l
	}
}

func TestLargestAdvertisementAndRecordLimit(t *testing.T) {
	a := require.New(t)
	c, s := connected(t)
	list := maximumAdvertisement()
	approve := testCatalog(list)
	id := list[0].id
	key := protocol{id, 16}
	approve.applications[key][1] = maxPlaintext
	for _, pair := range [][2]records{{c, s}, {s, c}} {
		sent := asyncSend(func() error { return pair[0].advertise(list, approve) })
		_, err := pair[1].read(false)
		a.NoError(err)
		a.NoError(<-sent)
	}
	a.Len(installed(t, s).selected, 64)
	e := extension{id: id, version: 16, kind: 1, payload: make([]byte, maxPlaintext-5-len(id))}
	n := c.out.count
	a.ErrorIs(c.sendExtension(e), ErrTooLarge)
	a.Equal(n, c.out.count)
	e.payload = e.payload[:65000]
	sent := asyncSend(func() error { return c.sendExtension(e) })
	rec, err := s.read(true)
	a.NoError(err)
	a.NoError(<-sent)
	a.Equal(&e, rec.extension)
	a.Equal(n+1, rec.metadata.Sequence)
	checkChat(t, c, s)
}
