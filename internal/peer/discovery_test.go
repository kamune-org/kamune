package peer

import (
	"bytes"
	"crypto/rand"
	"io"
	"maps"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/box/pb"
)

const board = "com.example.whiteboard"

func testCatalog(list advertisement) catalog {
	known := catalog{applications: make(handlers)}
	for _, f := range list {
		for _, v := range f.versions {
			known.applications[protocol{f.id, v}] = map[uint16]int{1: 32, 65535: 0}
		}
	}
	return known
}

func announce(t testing.TB, from, to records, list advertisement) {
	t.Helper()
	announceWithCatalog(t, from, to, list, testCatalog(list))
}

func announceWithCatalog(t testing.TB, from, to records, list advertisement, known catalog) {
	t.Helper()
	a := require.New(t)
	done := asyncSend(func() error { return from.advertise(list, known) })
	rec, err := to.read(true)
	a.NoError(err)
	a.Zero(rec)
	a.NoError(<-done)
}

func installed(t testing.TB, r records) featureView {
	t.Helper()
	a := require.New(t)
	view, err := r.features()
	a.NoError(err)
	return view
}

func checkChat(t testing.TB, from, to records) {
	t.Helper()
	a := require.New(t)
	next := to.in.count + 1
	sent := asyncSend(func() error { return from.send(chat, []byte("hello")) })
	rec, err := to.read(true)
	a.NoError(err)
	a.NoError(<-sent)
	a.Equal(chat, rec.metadata.Route)
	a.Equal(next, rec.metadata.Sequence)
	a.Equal([]byte("hello"), rec.data)
	a.NotNil(rec.signed)
	a.Nil(rec.extension)
}

// Exercise inbound policy independently from our local preflight. The
// payload still passes through a real signature, sequence, AEAD and wire.
func operation(t testing.TB, from, to records, route pb.Route, raw []byte, want error) {
	t.Helper()
	a := require.New(t)
	n, used := to.in.count, to.in.used
	plain, err := from.out.prepare(from.local, route, raw, time.Now())
	a.NoError(err)
	wire, err := from.out.seal(plain)
	a.NoError(err)
	sent := asyncSend(func() error { return writeFrame(from.wire, wire) })
	rec, err := to.read(true)
	a.ErrorIs(err, want)
	a.Zero(rec)
	a.NoError(<-sent)
	a.Equal(n+1, to.in.count)
	a.Equal(used+uint64(len(plain)), to.in.used)
	if want != nil {
		checkChat(t, from, to)
	}
}

func TestAdvertisementOrderAndOwnership(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		a := require.New(t)
		c, s := connected(t)
		if reverse {
			c, s = s, c
		}
		ours := advertisement{{board, []uint16{1, 2, 3}}, {"org.example.whiteboard", []uint16{1, 3, 5}}}
		theirs := advertisement{{board, []uint16{1, 2, 4}}, {"org.example.whiteboard", []uint16{1, 2, 3}}}
		initial := installed(t, c)
		a.Nil(initial.local)
		a.Nil(initial.remote)
		a.Nil(initial.selected)
		a.False(initial.remoteSpent)
		for range 16 {
			checkChat(t, c, s)
		}
		announce(t, s, c, theirs)
		view := installed(t, c)
		a.True(view.remoteSpent)
		a.Equal(theirs, view.remote)
		a.Nil(view.local)
		a.Nil(view.selected)
		a.ErrorIs(c.sendExtension(extension{id: board, version: 2, kind: 1}), ErrUnselected)
		checkChat(t, c, s)
		known := testCatalog(ours)
		// Implemented locally, deliberately absent from this offer.
		known.applications[protocol{board, 4}] = map[uint16]int{1: 32}
		done := asyncSend(func() error { return c.advertise(ours, known) })
		_, err := s.read(true)
		a.NoError(err)
		a.NoError(<-done)
		want := map[string]uint16{board: 2, "org.example.whiteboard": 3}
		snapshot := installed(t, c)
		a.Equal(want, snapshot.selected)
		a.Equal(want, installed(t, s).selected)
		a.Equal(ours, snapshot.local)
		a.Equal(theirs, snapshot.remote)
		// None of the original offer, caller's handlers or exposed
		// snapshot may change the installed version or message limits.
		ours[0].versions[1] = 9
		known.applications[protocol{board, 2}][1] = 0
		clear(snapshot.selected)
		snapshot.local[1].versions[1] = 99
		snapshot.remote[0].versions[0] = 7
		view = installed(t, c)
		a.Equal(want, view.selected)
		a.EqualValues(2, view.local[0].versions[1])
		a.EqualValues(3, view.local[1].versions[1])
		a.EqualValues(1, view.remote[0].versions[0])
		for _, ends := range [][2]records{{c, s}, {s, c}} {
			for id, v := range want {
				e := extension{id: id, version: v, kind: 1, payload: []byte{1, 2, 0}}
				sent := asyncSend(func() error { return ends[0].sendExtension(e) })
				rec, err := ends[1].read(true)
				a.NoError(err)
				a.NoError(<-sent)
				a.Equal(sessionData, rec.metadata.Route)
				a.Equal(&e, rec.extension)
				a.Nil(rec.data)
				a.Nil(rec.signed)
			}
		}
		duplicate := installed(t, c).local
		n := c.out.count
		a.ErrorIs(c.advertise(duplicate, testCatalog(duplicate)), ErrAdvertisementSpent)
		a.Equal(n, c.out.count)
		raw, err := duplicate.encode()
		a.NoError(err)
		operation(t, c, s, capabilities, raw, ErrAdvertisementSpent)
		operation(t, c, s, capabilities, []byte{0}, ErrAdvertisementSpent)
		a.Equal(want, installed(t, s).selected)
		a.Equal(duplicate, installed(t, s).remote)
	}
}

func TestInvalidFirstAdvertisement(t *testing.T) {
	prefix := rawOffer(board, 1)
	for _, raw := range [][]byte{
		nil, {65}, bytes.Repeat([]byte{1}, 8193),
		bytes.Join([][]byte{{2}, prefix, prefix}, nil),
		bytes.Join([][]byte{{2}, prefix, rawOffer("org.example.unknown", 2, 1)}, nil),
		rawExtension(board, 1, 1),
	} {
		a := require.New(t)
		c, s := connected(t)
		operation(t, c, s, capabilities, raw, ErrCapabilities)
		view := installed(t, s)
		a.True(view.remoteSpent)
		a.Nil(view.remote)
		good := advertisement{{board, []uint16{1}}}
		next, err := good.encode()
		a.NoError(err)
		operation(t, c, s, capabilities, next, ErrAdvertisementSpent)
		announce(t, s, c, good)
		a.Nil(installed(t, s).selected)
		operation(t, c, s, sessionData, rawExtension(board, 1, 1), ErrUnselected)
	}
}

func TestExplicitEmptyAndUnknownAdvertisement(t *testing.T) {
	a := require.New(t)
	c, s := connected(t)
	announce(t, c, s, advertisement{})
	view := installed(t, s)
	a.True(view.remoteSpent)
	a.NotNil(view.remote)
	a.Empty(view.remote)
	announce(t, s, c, advertisement{})
	a.NotNil(installed(t, c).selected)
	a.Empty(installed(t, c).selected)
	checkChat(t, c, s)

	c, s = connected(t)
	list := advertisement{{board, []uint16{1, 3}}}
	unknown := advertisement{{board, []uint16{1}}, {"kamune.unknown", []uint16{1}}, {"org.example.other", []uint16{4}}}
	raw, err := unknown.encode()
	a.NoError(err)
	operation(t, c, s, capabilities, raw, nil)
	announce(t, s, c, list)
	v := installed(t, s)
	a.Equal(unknown, v.remote)
	a.Equal(map[string]uint16{board: 1}, v.selected)
	operation(t, c, s, sessionData, rawExtension("kamune.unknown", 1, 1), ErrUnselected)
	operation(t, c, s, sessionData, rawExtension("org.example.other", 4, 1), ErrUnselected)
	a.Equal(v, installed(t, s))
}

func TestExtensionRejectionKeepsSelections(t *testing.T) {
	a := require.New(t)
	c, s := connected(t)
	list := advertisement{{board, []uint16{1, 3}}}
	announce(t, c, s, list)
	announce(t, s, c, list)
	before := installed(t, s)
	ad, err := list.encode()
	a.NoError(err)
	for _, tc := range []struct {
		raw  []byte
		want error
	}{
		{nil, ErrExtension}, {ad, ErrExtension},
		{rawExtension(board, 3, 0), ErrExtension},
		{rawExtension(board, 1, 1), ErrUnselected},
		{rawExtension(board, 2, 1), ErrUnselected},
		{rawExtension("org.example.whiteboard", 3, 1), ErrUnselected},
		{rawExtension(board, 3, 2), ErrMessageType},
		{append(rawExtension(board, 3, 1), make([]byte, 33)...), ErrTooLarge},
		{append(rawExtension(board, 3, 65535), 0), ErrTooLarge},
	} {
		n := c.out.count
		a.ErrorIs(c.send(sessionData, tc.raw), tc.want)
		a.Equal(n, c.out.count)
		operation(t, c, s, sessionData, tc.raw, tc.want)
		a.Equal(before, installed(t, s))
	}
	// Payload bytes that resemble an advertisement are ordinary chat
	// on the chat route. No trial parsing or feature dispatch.
	sent := asyncSend(func() error { return c.send(chat, ad) })
	rec, err := s.read(true)
	a.NoError(err)
	a.NoError(<-sent)
	a.Equal(ad, rec.data)
	a.Nil(rec.extension)
	a.Equal(before, installed(t, s))
}

func TestExtensionNamespaces(t *testing.T) {
	a := require.New(t)
	c, s := connected(t)
	const app = "com.example.file-transfer"
	list := advertisement{{app, []uint16{1}}, {fileExample, []uint16{1}}}
	known := catalog{
		standard:     handlers{{fileExample, 1}: {1: 32}},
		applications: handlers{{app, 1}: {2: 32}},
	}
	announceWithCatalog(t, c, s, list, known)
	announceWithCatalog(t, s, c, list, known)
	for _, side := range [][2]records{{c, s}, {s, c}} {
		from, to := side[0], side[1]
		before := installed(t, to)
		a.Equal(map[string]uint16{fileExample: 1, app: 1}, before.selected)
		for _, msg := range []extension{
			{id: fileExample, version: 1, kind: 1, payload: []byte{1}},
			{id: app, version: 1, kind: 2, payload: []byte{2}},
		} {
			// A type implemented only by the other namespace is invalid.
			operation(t, from, to, sessionData, rawExtension(msg.id, 1, 3-msg.kind), ErrMessageType)
			done := asyncSend(func() error { return from.sendExtension(msg) })
			got, err := to.read(true)
			a.NoError(err)
			a.NoError(<-done)
			a.Equal(&msg, got.extension)
			a.Nil(got.signed)
			a.Equal(before, installed(t, to))
		}
	}
}

func TestAdvertisementPreflightAndCompetingSends(t *testing.T) {
	a := require.New(t)
	c, s := connected(t)
	for _, item := range []offer{{"kamune.unknown", []uint16{1}}, {"bad", []uint16{1}}, {board, []uint16{1, 1}}} {
		list := advertisement{item}
		a.ErrorIs(c.advertise(list, testCatalog(list)), ErrCapabilities)
	}
	list := advertisement{{board, []uint16{1}}}
	raw, err := list.encode()
	a.NoError(err)
	a.ErrorIs(c.send(capabilities, raw), ErrCapabilities)
	a.ErrorIs(c.advertise(list, catalog{}), ErrCapabilities)
	invalid := testCatalog(list)
	invalid.applications[protocol{board, 1}][0] = 1
	a.ErrorIs(c.advertise(list, invalid), ErrCapabilities)
	func() {
		old := rand.Reader
		defer func() { rand.Reader = old }()
		rand.Reader = iotest.ErrReader(io.ErrUnexpectedEOF)
		a.ErrorIs(c.advertise(list, testCatalog(list)), io.ErrUnexpectedEOF)
	}()
	a.Zero(c.out.count)
	a.Nil(installed(t, c).local)
	post := func() error { return c.advertise(list, testCatalog(list)) }
	first, second := asyncSend(post), asyncSend(post)
	_, err = s.read(false)
	a.NoError(err)
	one, two := <-first, <-second
	if one != nil {
		one, two = two, one
	}
	a.NoError(one)
	a.ErrorIs(two, ErrAdvertisementSpent)
	a.EqualValues(1, c.out.count)
	a.Equal(list, installed(t, s).remote)
}

func TestNoAdvertisementDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		c, s := connected(t)
		for _, r := range []records{c, s} {
			a.NoError(r.wire.(stream).SetDeadline(time.Time{}))
		}
		offer := advertisement{{board, []uint16{1}}}
		announce(t, c, s, offer)
		time.Sleep(10 * 24 * time.Hour)
		checkChat(t, s, c)
		announce(t, s, c, offer)
		a.True(maps.Equal(installed(t, s).selected, map[string]uint16{board: 1}))
	})
}
