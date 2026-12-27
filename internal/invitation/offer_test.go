package invitation

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOfferEffectiveDeadline(t *testing.T) {
	start := testTime().start
	for _, tc := range []struct {
		name                   string
		received, policy, hard time.Duration
		want                   uint64
	}{
		{"day", 0, maximum, 2 * maximum, epoch + 86400},
		{"requested", time.Hour, maximum, 2 * maximum, epoch + 86400},
		{"policy", 1750 * time.Millisecond, 1500 * time.Millisecond, maximum, epoch + 3},
		{"channel", 0, maximum, time.Hour - 1, epoch + 3599},
		{"offer", 0, maximum, 10 * time.Minute, epoch + 600},
		{"fraction left", time.Second - 1, maximum, time.Second, epoch + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			receipt := start.Add(tc.received)
			o, err := Issue(receipt, epoch, epoch+86400, tc.policy, start.Add(tc.hard))
			a.NoError(err)
			status, err := o.At(receipt)
			a.NoError(err)
			a.Equal(tc.want, status.Expiry)
			a.NotZero(status.Instance)
			end := time.Unix(int64(tc.want), 0).UTC()
			a.Equal(end, status.Until)
			alias := o
			a.NoError(alias.CheckDial(end.Add(-1), epoch, tc.want, status.Instance))
			a.ErrorIs(o.CheckDial(end, epoch, tc.want, status.Instance), ErrExpired)
			got, err := alias.At(receipt)
			a.ErrorIs(err, ErrExpired)
			a.Zero(got)
		})
	}
}

func TestOfferRejectsInvalidBoundsAndEntropy(t *testing.T) {
	a := require.New(t)
	start := testTime().start
	for _, tc := range []struct {
		created, expiry uint64
		policy, hard    time.Duration
		cause           error
	}{
		{0, epoch + 10, maximum, maximum, ErrLifetime},
		{epoch, epoch, maximum, maximum, ErrLifetime},
		{epoch, epoch + 86401, maximum, time.Second, ErrLifetime},
		{epoch, math.MaxUint64, maximum, time.Second, ErrLifetime},
		{epoch + 1, epoch + 10, maximum, maximum, ErrClock},
		{epoch - 1, epoch, maximum, maximum, ErrExpired},
		{epoch, epoch + 10, 0, maximum, ErrLifetime},
		{epoch, epoch + 10, time.Second - 1, maximum, ErrExpired},
		{epoch, epoch + 10, maximum, time.Second - 1, ErrExpired},
	} {
		o, err := Issue(start, tc.created, tc.expiry, tc.policy, start.Add(tc.hard))
		a.ErrorIs(err, tc.cause)
		a.Zero(o)
	}
	for _, wire := range [][]byte{nil, {1, 2, 3}, make([]byte, 16)} {
		id, err := freshInstance(bytes.NewReader(wire))
		a.ErrorIs(err, ErrInstance)
		a.Zero(id)
	}
}

func TestOfferDialCannotAlterListener(t *testing.T) {
	a := require.New(t)
	start := testTime().start
	issued := func() (Offer, Acceptance) {
		t.Helper()
		o, err := Issue(start, epoch, epoch+60, maximum, start.Add(20*time.Second))
		a.NoError(err)
		got, err := o.At(start)
		a.NoError(err)
		a.Equal(uint64(epoch+20), got.Expiry)
		return o, got
	}
	o, accepted := issued()
	id, expiry := accepted.Instance, accepted.Expiry
	other := id
	other[15] ^= 1
	at := start.Add(10 * time.Second)
	a.ErrorIs(o.CheckDial(at, epoch, epoch+1, other), ErrUnavailable)
	a.ErrorIs(o.CheckDial(at, epoch, epoch+1, id), ErrAcceptance)
	a.ErrorIs(o.CheckDial(at, epoch, epoch+60, id), ErrAcceptance)
	a.ErrorIs(o.CheckDial(at, epoch+1, expiry, id), ErrAcceptance)
	a.NoError(o.CheckDial(at, epoch, expiry, id))
	got, err := o.At(at)
	a.NoError(err)
	a.Equal(accepted, got)
	for _, v := range []any{o, accepted} {
		a.Equal("[redacted]", fmt.Sprintf("%#v", v))
		data, err := json.Marshal(v)
		a.NoError(err)
		a.JSONEq(`"[redacted]"`, string(data))
	}
	alias := o
	alias.Retire()
	o.Retire()
	a.ErrorIs(o.CheckDial(at, epoch, expiry, id), ErrUnavailable)
	a.ErrorIs(alias.CheckDial(at.Add(time.Minute), epoch, expiry, id), ErrUnavailable)
	// Losing service state never lets a dial reconstruct an offer.
	var missing Offer
	missing.Retire()
	_, err = missing.At(at)
	a.ErrorIs(err, ErrUnavailable)
	a.ErrorIs(missing.CheckDial(at, epoch, expiry, id), ErrUnavailable)
	replacement, renewed := issued()
	a.NotEqual(id, renewed.Instance)
	a.ErrorIs(replacement.CheckDial(at, epoch, expiry, id), ErrUnavailable)
	a.NoError(replacement.CheckDial(at, epoch, expiry, renewed.Instance))
}

func TestOfferCommitRechecksReceipt(t *testing.T) {
	a := require.New(t)
	start := testTime().start
	for _, tc := range []struct {
		delay time.Duration
		cause error
	}{
		{-1, ErrClock},
		{30 * time.Second, ErrExpired},
		{time.Minute, ErrExpired},
	} {
		o, err := Issue(start, epoch, epoch+60, 30*time.Second, start.Add(time.Hour))
		a.NoError(err)
		alias := o
		accept, err := o.At(start.Add(tc.delay))
		a.ErrorIs(err, tc.cause)
		a.Zero(accept)
		_, err = alias.At(start.Add(time.Second))
		a.ErrorIs(err, tc.cause)
	}
}
