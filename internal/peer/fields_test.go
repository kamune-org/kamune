package peer

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const exampleID = "KDWH3W6LP7ZB6RZNXC56RTME"

func TestSlotBoundaries(t *testing.T) {
	for _, d := range []display{
		{}, {"Robin", ""}, {"", "1.2"}, {"Sam\x00", "a\x00b"},
		{strings.Repeat("é", 32), strings.Repeat("界", 10) + "ia"},
	} {
		a := require.New(t)
		buf := bytes.Repeat([]byte{0xff}, 98)
		a.NoError(d.put(buf))
		a.EqualValues(len(d.name), buf[0])
		a.Equal(d.name, string(buf[1:1+len(d.name)]))
		a.EqualValues(len(d.release), buf[65])
		a.Equal(d.release, string(buf[66:66+len(d.release)]))
		got, err := getDisplay(buf)
		a.NoError(err)
		a.Equal(d, got)
	}
	a := require.New(t)
	for _, d := range []display{
		{strings.Repeat("a", 65), ""}, {"", strings.Repeat("é", 17)},
		{"\xff", ""}, {"", "\xc2"},
	} {
		_, err := (request{mode: wantNew, display: d}).encode()
		a.ErrorIs(err, ErrFrame)
		_, err = (decision{outcome: newSession, display: d}).encode()
		a.ErrorIs(err, ErrFrame)
	}
	for _, tc := range []struct {
		at    int
		value byte
	}{
		{0, 65}, {65, 33}, {64, 1}, {97, 1}, {1, 0x80}, {66, 0xff},
	} {
		raw := make([]byte, 155)
		raw[0], raw[65], raw[98] = 1, 1, 1
		raw[tc.at] = tc.value
		_, err := parseRequest(raw)
		a.ErrorIs(err, ErrFrame)
		reply := make([]byte, 132)
		reply[0] = 1
		copy(reply[2:], raw[:98])
		_, err = parseDecision(reply)
		a.ErrorIs(err, ErrFrame)
	}
}

func TestRequestLayout(t *testing.T) {
	a := require.New(t)
	for code := range 256 {
		for _, id := range []sessionID{"", exampleID} {
			r := request{mode: requestMode(code), generation: generation{7}, id: id}
			wire, err := r.encode()
			expected := make([]byte, 155)
			expected[98], expected[123] = byte(code), 7
			copy(expected[99:], id)
			got, parseErr := parseRequest(expected)
			if (code == 1 || code == 2) && id == "" || (3 <= code && code <= 5) && id != "" {
				a.NoError(err)
				a.NoError(parseErr)
				a.Equal(expected, wire)
				a.Equal(r, got)
			} else {
				a.ErrorIs(err, ErrFrame)
				a.ErrorIs(parseErr, ErrFrame)
				a.Nil(wire)
				a.Zero(got)
			}
		}
	}
	for _, id := range []string{exampleID[:23], exampleID + "A", "a" + exampleID[1:],
		"1" + exampleID[1:], "8" + exampleID[1:], exampleID[:23] + "=", "\x00" + exampleID[1:]} {
		_, err := (request{mode: continueOnly, id: sessionID(id), generation: generation{7}}).encode()
		a.ErrorIs(err, ErrFrame)
		if len(id) <= 24 {
			buf := make([]byte, 155)
			buf[98] = 4
			copy(buf[99:], id)
			_, err = parseRequest(buf)
			a.ErrorIs(err, ErrFrame)
		}
	}
	for _, n := range []int{0, 154, 156} {
		_, err := parseRequest(make([]byte, n))
		a.ErrorIs(err, ErrFrame)
	}
}

func TestConfirmLayout(t *testing.T) {
	a := require.New(t)
	for code := range 256 {
		for _, why := range []byte{0, 1, 2, 3, 4, 5, 6, 0xff} {
			d := decision{outcome: outcome(code), reason: reason(why)}
			wire, err := d.encode()
			expected := make([]byte, 132)
			expected[0], expected[1] = byte(code), why
			got, parseErr := parseDecision(expected)
			if (code >= 1 && code <= 4 && why == 0) || (code == 5 && why >= 1 && why <= 5) {
				a.NoError(err)
				a.NoError(parseErr)
				a.Equal(expected, wire)
				a.Equal(d, got)
			} else {
				a.ErrorIs(err, ErrFrame)
				a.ErrorIs(parseErr, ErrFrame)
				a.Nil(wire)
				a.Zero(got)
			}
		}
	}
	for _, n := range []int{0, 131, 133} {
		_, err := parseDecision(make([]byte, n))
		a.ErrorIs(err, ErrFrame)
	}
	for _, d := range []decision{
		{outcome: busy}, {outcome: stop, reason: genericRejection},
		{outcome: stop, reason: pairingMismatch}, {outcome: stop, reason: continuationUnavailable},
		{outcome: stop, reason: recoveryDeclined}, {outcome: stop, reason: policyRefusal},
	} {
		wire, err := d.encode()
		a.NoError(err)
		for _, i := range []int{2, 67} {
			bad := bytes.Clone(wire)
			bad[i], bad[i+1] = 1, 'x'
			_, err := parseDecision(bad)
			a.ErrorIs(err, ErrFrame)
		}
		leak := d
		leak.name = "not disclosed"
		_, err = leak.encode()
		a.ErrorIs(err, ErrFrame)
		wire[100] = 9
		d.generation = generation{9}
		got, parseErr := parseDecision(wire)
		encoded, err := d.encode()
		if d.reason == genericRejection {
			a.ErrorIs(err, ErrFrame)
			a.ErrorIs(parseErr, ErrFrame)
		} else {
			a.NoError(err)
			a.NoError(parseErr)
			a.Equal(d, got)
			a.Equal(wire, encoded)
		}
	}
}

func TestRequestDecisionAgreement(t *testing.T) {
	a := require.New(t)
	for _, tc := range []struct {
		mode            requestMode
		id              sessionID
		same, different []outcome
	}{
		{wantNew, "", []outcome{newSession}, nil},
		{wantRecovery, "", nil, []outcome{recovery}},
		{continueOrNew, exampleID, []outcome{continued, newSession}, nil},
		{continueOnly, exampleID, []outcome{continued}, nil},
		{wantFallback, exampleID, []outcome{newSession}, nil},
	} {
		for _, local := range []generation{{}, {1}} {
			r := request{mode: tc.mode, id: tc.id, generation: local}
			if tc.id != "" && local == (generation{}) {
				_, err := r.encode()
				a.ErrorIs(err, ErrFrame)
				raw := make([]byte, 155)
				raw[98] = byte(tc.mode)
				copy(raw[99:], tc.id)
				got, err := parseRequest(raw)
				a.NoError(err)
				a.Equal(r, got)
			}
			for _, remote := range []generation{{}, {1}, {2}} {
				allowed := tc.same
				if local != remote {
					allowed = tc.different
				}
				if tc.id != "" && local == (generation{}) {
					allowed = nil
				}
				for _, result := range []outcome{newSession, continued, recovery, busy, stop} {
					d := decision{outcome: result, generation: remote}
					if result == stop {
						d.reason = policyRefusal
					}
					a.Equal(slices.Contains(allowed, result), r.permitsSuccess(d), "request=%v decision=%v", r, d)
				}
			}
		}
	}
}

func FuzzHandshakeFields(f *testing.F) {
	first := make([]byte, 155)
	first[98] = 1
	f.Add(first)
	second := make([]byte, 132)
	second[0] = 1
	f.Add(second)
	prior := bytes.Clone(first)
	prior[98], prior[123] = 4, 1
	copy(prior[99:], exampleID)
	f.Add(prior)
	f.Fuzz(func(t *testing.T, raw []byte) {
		a := require.New(t)
		if r, err := parseRequest(raw); err == nil {
			out, err := r.encode()
			if r.id != "" && r.generation == (generation{}) {
				a.ErrorIs(err, ErrFrame)
			} else {
				a.NoError(err)
				a.Equal(raw, out)
			}
		}
		if d, err := parseDecision(raw); err == nil {
			out, err := d.encode()
			a.NoError(err)
			a.Equal(raw, out)
		}
	})
}
