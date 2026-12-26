package peer

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/box/pb"
)

// Bypass the driver's control handling to inspect the authenticated
// record on the wire, including the exact Ping or Pong that was sent.
func readControl(t testing.TB, r records, route pb.Route) []byte {
	t.Helper()
	a := require.New(t)
	raw, err := r.wire.readFrame(recordLength)
	a.NoError(err)
	rec, err := r.in.open(r.attached.pin.Identity, raw, true)
	a.NoError(err)
	a.Equal(route, rec.metadata.Route)
	a.Nil(rec.signed)
	return rec.data
}

func TestEncryptedControlVectors(t *testing.T) {
	for _, tc := range components(t, "control.", 4) {
		t.Run(tc.ID, func(t *testing.T) {
			a := require.New(t)
			var input map[string]string
			var expect struct {
				Action      string `json:"action"`
				Route       string `json:"route"`
				Echo        string `json:"data_hex"`
				Outstanding string `json:"outstanding_hex"`
				EncodeData  bool   `json:"encode_data"`
			}
			a.NoError(json.Unmarshal(tc.Input, &input))
			a.NoError(json.Unmarshal(tc.Expected, &expect))
			route, err := strconv.Atoi(input["route"])
			a.NoError(err)
			data, err := hex.DecodeString(input["data_hex"])
			a.NoError(err)
			c, s := connected(t)
			var pending *challenge
			if value := input["outstanding_hex"]; value != "" {
				pending = &challenge{ctx: t.Context(), ack: make(chan struct{}), value: [8]byte(fromHex(t, value))}
				s.probe = pending
			}
			meta, err := encodeMetadata([16]byte{3}, time.Unix(0, 0), 1, pb.Route(route))
			a.NoError(err)
			plain, err := envelope(c.local, meta, data)
			a.NoError(err)
			body, err := parseEnvelope(plain)
			a.NoError(err)
			wire, err := c.out.seal(plain)
			a.NoError(err)
			done := asyncSend(func() error { _, err := c.wire.writeFrame(wire); return err })
			in := s.in
			rec, err := s.read(true)
			a.Zero(rec)
			a.NoError(<-done)
			switch expect.Action {
			case "abort":
				a.ErrorIs(err, ErrControl)
				a.Nil(s.in)
				a.Nil(s.out)
				a.Zero(in.count)
				return
			case "reply":
				a.NoError(err)
				a.Equal(strconv.Itoa(int(pong)), expect.Route)
				a.Equal(fromHex(t, expect.Echo), readControl(t, c, pong))
			case "ignore":
				a.NoError(err)
				a.Same(pending, s.probe)
				a.Equal(fromHex(t, expect.Outstanding), pending.value[:])
				select {
				case <-pending.ack:
					t.Fatal("accepted unmatched echo")
				default:
				}
			case "graceful":
				a.ErrorIs(err, ErrPeerClose)
				a.Nil(s.in)
				a.Equal(expect.EncodeData, body.Data != nil)
			default:
				t.Fatalf("unknown action %q", expect.Action)
			}
			a.EqualValues(1, in.count)
			a.EqualValues(len(plain), in.used)
		})
	}
}

func TestSimultaneousPings(t *testing.T) {
	a := require.New(t)
	c, s := connected(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var operations []<-chan error
	for _, r := range []records{c, s} {
		operations = append(operations, asyncSend(func() error { return r.checkAlive(ctx) }))
	}
	for _, r := range []records{c, s} {
		operations = append(operations, asyncSend(func() error {
			for range 2 {
				_, err := r.read(false)
				if err != nil {
					return err
				}
			}
			return nil
		}))
	}
	for _, done := range operations {
		a.NoError(<-done)
	}
	for _, r := range []records{c, s} {
		r.mu.Lock()
		out, in, p := r.out.count, r.in.count, r.probe
		r.mu.Unlock()
		a.EqualValues(2, out)
		a.EqualValues(2, in)
		a.Nil(p)
	}
}

func TestExpiredAndUnmatchedPong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := require.New(t)
		c, s := connected(t)
		check := func() (<-chan error, []byte) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			t.Cleanup(cancel)
			done := asyncSend(func() error { return c.checkAlive(ctx) })
			return done, readControl(t, s, ping)
		}
		first, old := check()
		a.ErrorIs(<-first, context.DeadlineExceeded)
		second, current := check()
		a.NotEqual(old, current)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		a.ErrorIs(c.checkAlive(ctx), ErrProbePending)
		pongReply := func(data []byte) {
			sent := asyncSend(func() error { return s.send(pong, data) })
			rec, err := c.read(false)
			a.NoError(err)
			a.Zero(rec)
			a.NoError(<-sent)
		}
		pongReply(old)
		synctest.Wait()
		select {
		case <-second:
			t.Fatal("late Pong satisfied next request")
		default:
		}
		pongReply(current)
		a.NoError(<-second)
		pongReply(current)
		done := asyncSend(func() error { return s.send(chat, []byte{42}) })
		rec, err := c.read(false)
		a.NoError(err)
		a.EqualValues(4, rec.metadata.Sequence)
		a.Equal([]byte{42}, rec.data)
		a.NoError(<-done)
	})
}

func TestMalformedControlNeverClosesSession(t *testing.T) {
	for _, route := range []pb.Route{ping, pong, closeChat} {
		for _, n := range []int{7, 9} {
			a := require.New(t)
			c, s := connected(t)
			o := s.owner.(*reservation)
			meta, err := encodeMetadata([16]byte{}, time.Now(), 1, route)
			a.NoError(err)
			body, err := envelope(c.local, meta, make([]byte, n))
			a.NoError(err)
			wire, err := c.out.seal(body)
			a.NoError(err)
			sent := asyncSend(func() error { _, err := c.wire.writeFrame(wire); return err })
			got, err := s.read(true)
			a.ErrorIs(err, ErrControl)
			a.Zero(got)
			a.NoError(<-sent)
			a.Equal(1, o.releases)
			a.Equal(interrupted, o.reason)
			a.ErrorIs(s.send(chat, nil), ErrRetired)
		}
	}
}
