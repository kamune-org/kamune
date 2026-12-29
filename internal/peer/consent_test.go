package peer

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A test-only whiteboard application. Each edit names a request and a
// colour. Local policy permits one pending or approved edit at a time.
// Disabling the board cancels both. These rules belong to the example.
const (
	boardRequest uint16 = iota + 1
	boardAccept
	boardDecline
	boardApply
)

type boardEdit [2]byte

type boardPermission struct {
	pending, approved boardEdit
}

func (p *boardPermission) decide(edit boardEdit, allow bool) uint16 {
	if edit == (boardEdit{}) || p.pending != edit {
		return 0
	}
	p.pending = boardEdit{}
	if !allow {
		return boardDecline
	}
	p.approved = edit
	return boardAccept
}

func (p *boardPermission) take(edit boardEdit) bool {
	if edit == (boardEdit{}) || p.approved != edit {
		return false
	}
	p.approved = boardEdit{}
	return true
}

type whiteboard struct {
	boardPermission
	available bool
	lastID    byte
	drawn     []byte
}

func (b *whiteboard) enable(on bool) {
	b.available = on
	if !on {
		b.boardPermission = boardPermission{}
	}
}

// A received request can prompt the user. Only a local decision can
// move an edit from pending to approved.
func (b *whiteboard) receive(e *extension) uint16 {
	if !b.available || len(e.payload) != len(boardEdit{}) {
		return boardDecline
	}
	edit := boardEdit(e.payload)
	switch e.kind {
	case boardRequest:
		if edit[0] <= b.lastID || b.boardPermission != (boardPermission{}) {
			return boardDecline
		}
		b.lastID, b.pending = edit[0], edit
	case boardApply:
		if !b.take(edit) {
			return boardDecline
		}
		b.drawn = append(b.drawn, edit[1])
	default:
		return boardDecline
	}
	return 0
}

func TestExtensionAvailabilityAndConsent(t *testing.T) {
	for _, receiver := range []string{"dialer", "listener"} {
		t.Run(receiver, func(t *testing.T) {
			from, to := connected(t)
			if receiver == "dialer" {
				from, to = to, from
			}
			exerciseBoard(t, from, to)
		})
	}
}

func exerciseBoard(t *testing.T, from, to records) {
	a := require.New(t)
	known := catalog{applications: make(handlers)}
	for _, v := range []uint16{1, 3, 5, 7} {
		known.applications[protocol{board, v}] = map[uint16]int{
			boardRequest: 2, boardAccept: 2, boardDecline: 2, boardApply: 2,
		}
	}
	announceWithCatalog(t, from, to, advertisement{{board, []uint16{1, 3, 5}}}, known)
	announceWithCatalog(t, to, from, advertisement{{board, []uint16{1, 3, 7}}}, known)
	left, right := installed(t, from), installed(t, to)
	a.Equal(map[string]uint16{board: 3}, left.selected)
	a.Equal(left.selected, right.selected)
	// Account for every record since the two advertisements.
	// Toggling availability must not send anything in either direction.
	sent := map[records]uint64{from: 1, to: 1}
	check := func() {
		t.Helper()
		a.Equal(left, installed(t, from))
		a.Equal(right, installed(t, to))
		a.Equal(sent[from], from.out.count)
		a.Equal(sent[from], to.in.count)
		a.Equal(sent[to], to.out.count)
		a.Equal(sent[to], from.in.count)
	}
	deliver := func(src, dst records, kind uint16, edit boardEdit) *extension {
		t.Helper()
		msg := extension{id: board, version: left.selected[board], kind: kind, payload: edit[:]}
		done := asyncSend(func() error { return src.sendExtension(msg) })
		got, err := dst.read(true)
		a.NoError(err)
		a.NoError(<-done)
		sent[src]++
		a.Equal(sent[src], got.metadata.Sequence)
		a.Equal(sessionData, got.metadata.Route)
		a.Equal(&msg, got.extension)
		a.Nil(got.data)
		a.Nil(got.signed)
		check()
		return got.extension
	}
	chatBothWays := func() {
		t.Helper()
		checkChat(t, from, to)
		checkChat(t, to, from)
		sent[from]++
		sent[to]++
		check()
	}

	var sender boardPermission
	var app whiteboard
	reply := func(edit boardEdit, response uint16) {
		t.Helper()
		msg := deliver(to, from, response, edit)
		a.Equal(response, sender.decide(boardEdit(msg.payload), msg.kind == boardAccept))
		if msg.kind == boardDecline {
			chatBothWays()
		}
	}
	request := func(edit boardEdit, want uint16) {
		t.Helper()
		sender = boardPermission{pending: edit}
		response := app.receive(deliver(from, to, boardRequest, edit))
		a.Equal(want, response)
		if response == boardDecline {
			reply(edit, response)
		}
		a.False(sender.take(edit))
	}
	decide := func(edit boardEdit, allow bool, want uint16) {
		t.Helper()
		response := app.decide(edit, allow)
		a.Equal(want, response)
		reply(edit, response)
	}
	// Inject a validly framed operation independently of the sender
	// gate. A peer cannot grant itself permission by sending data.
	reject := func(edit boardEdit) {
		t.Helper()
		before := len(app.drawn)
		a.Equal(boardDecline, app.receive(deliver(from, to, boardApply, edit)))
		a.Len(app.drawn, before)
		chatBothWays()
	}

	app.enable(true)
	first := boardEdit{1, 10}
	request(first, 0)
	reject(first)
	app.enable(false)
	check()
	unavailable := boardEdit{2, 20}
	request(unavailable, boardDecline)
	reject(unavailable)
	app.enable(true)
	check()
	a.Zero(app.decide(first, true))
	a.Zero(app.decide(unavailable, true))
	reject(first)

	denied := boardEdit{3, 30}
	request(denied, 0)
	decide(denied, false, boardDecline)
	a.False(sender.take(denied))
	reject(denied)

	// The sender can still hold a grant after the receiver has
	// disabled the feature. Both sides have to check permission.
	canceled := boardEdit{4, 40}
	request(canceled, 0)
	decide(canceled, true, boardAccept)
	app.enable(false)
	check()
	app.enable(true)
	check()
	a.True(sender.take(canceled))
	reject(canceled)

	accepted := boardEdit{5, 50}
	request(accepted, 0)
	a.Zero(app.decide(canceled, true))
	reject(accepted)
	decide(accepted, true, boardAccept)
	for _, wrong := range []boardEdit{{denied[0], accepted[1]}, {accepted[0], 51}} {
		a.False(sender.take(wrong))
		reject(wrong)
	}
	a.True(sender.take(accepted))
	a.Zero(app.receive(deliver(from, to, boardApply, accepted)))
	a.Equal([]byte{50}, app.drawn)
	a.False(sender.take(accepted))
	reject(accepted)

	next := boardEdit{6, 60}
	request(next, 0)
	reject(next)
	decide(next, true, boardAccept)
	a.True(sender.take(next))
	a.Zero(app.receive(deliver(from, to, boardApply, next)))
	a.Equal([]byte{50, 60}, app.drawn)
	chatBothWays()
}
