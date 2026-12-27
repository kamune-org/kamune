package invitation

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWindowSharesIssuerDeadline(t *testing.T) {
	a := require.New(t)
	start := testTime().start.Add(250 * time.Millisecond)
	w, err := StartWindow(start, epoch, epoch+60)
	a.NoError(err)
	alias := w
	none, id := [16]byte{}, [16]byte{1}
	a.True(w.Matches(epoch, epoch+60, none))
	a.False(w.Matches(epoch, epoch+60, id))
	a.False(w.Matches(epoch+1, epoch+60, none))
	a.False(w.Matches(epoch, epoch+59, none))
	a.NoError(alias.Bind(start.Add(10*time.Second), id, epoch+20))
	a.True(w.Matches(epoch, epoch+20, id))
	end := time.Unix(epoch+20, 0).UTC()
	a.NoError(w.Bind(end.Add(-1), id, epoch+20))
	until, err := alias.Until(end.Add(-1))
	a.NoError(err)
	a.Equal(end, until)
	until, err = w.Until(end)
	a.ErrorIs(err, ErrExpired)
	a.Zero(until)
	a.ErrorIs(alias.Bind(start, id, epoch+20), ErrExpired)
	a.False(alias.Matches(epoch, epoch+20, id))
	a.Equal("[redacted]", fmt.Sprintf("%#v", alias))
}

func TestWindowImportedDeadline(t *testing.T) {
	a := require.New(t)
	p := testPayload(t, "udp://example.org:4111")
	link, err := p.link()
	a.NoError(err)
	source := testTime()
	// Import after a wall jump. Elapsed time since the clock origin
	// is shorter than the wall difference. Preserve the parsed clock.
	got, d, err := parseLink(link, source.sample(10*time.Second, 0))
	a.NoError(err)
	w := Window{d: d}
	a.True(w.Matches(epoch, epoch+600, got.instance))
	at := source.start.Add(12 * time.Second)
	until, err := w.Until(at)
	a.NoError(err)
	a.Equal(source.start.Add(590*time.Second), until)
	a.NoError(w.Bind(at, got.instance, epoch+600))
	a.ErrorIs(w.Bind(at, got.instance, epoch+599), ErrAcceptance)
	a.ErrorIs(d.check(source.at(at)), ErrAcceptance)
}

func TestWindowInvalidClock(t *testing.T) {
	a := require.New(t)
	at := testTime().start
	w, err := StartWindow(at, epoch+1, epoch+2)
	a.ErrorIs(err, ErrClock)
	a.Zero(w)
	a.False(w.Matches(0, 0, [16]byte{}))
	a.ErrorIs(w.Bind(at, [16]byte{1}, epoch+2), ErrLifetime)
	_, err = w.Until(at)
	a.ErrorIs(err, ErrLifetime)
	w, err = StartWindow(at, epoch, epoch+2)
	a.NoError(err)
	_, err = w.Until(at.Add(-1))
	a.ErrorIs(err, ErrClock)
	_, err = w.Until(at.Add(1))
	a.ErrorIs(err, ErrClock)
}

func TestAttemptIsLocalToOneUse(t *testing.T) {
	a := require.New(t)
	first, second := newAttempt(), newAttempt()
	waiting := map[Attempt]int{first: 1, second: 2}
	alias := first
	delete(waiting, alias)
	a.Len(waiting, 1)
	a.Equal(2, waiting[second])
	a.Zero(waiting[Attempt{}])
	a.True(first != (Attempt{}))
	a.Equal("[redacted]", fmt.Sprintf("%#v", alias))
}
