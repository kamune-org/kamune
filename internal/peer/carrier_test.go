package peer

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"maps"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtaci/kcp-go/v5"

	"github.com/kamune-org/kamune/internal/relaywire"
	"github.com/kamune-org/kamune/internal/udppath"
)

func TestStreamFraming(t *testing.T) {
	a := require.New(t)
	l, r := pipe(t)
	s := stream{l}
	for _, n := range []int{0, 65536} {
		_, err := s.writeFrame(make([]byte, n))
		a.ErrorIs(err, ErrFrame)
	}
	for _, n := range []int{clientSize, serverSize, 5465, 5620, 238, maxRecord} {
		frame := bytes.Repeat([]byte{byte(n)}, n)
		sent := asyncSend(func() error { _, err := s.writeFrame(frame); return err })
		buf := make([]byte, n+2)
		_, err := io.ReadFull(r, buf)
		a.NoError(err)
		a.NoError(<-sent)
		a.EqualValues(n, binary.BigEndian.Uint16(buf))
		a.Equal(frame, buf[2:])
	}
}

func TestOnlyUntouchedReadTimeoutIsRetryable(t *testing.T) {
	for _, prefix := range [][]byte{nil, {2}, {2, 16}, {2, 16, 1}} {
		synctest.Test(t, func(t *testing.T) {
			a := require.New(t)
			c, s := connected(t)
			in := s.in
			reader := s.wire.(stream)
			writer := c.wire.(stream)
			a.NoError(reader.SetReadDeadline(time.Now().Add(time.Second)))
			if len(prefix) > 0 {
				done := asyncSend(func() error { _, err := writer.Write(prefix); return err })
				defer func() { a.NoError(<-done) }()
			}
			rec, err := s.read(true)
			a.ErrorIs(err, os.ErrDeadlineExceeded)
			a.Zero(rec)
			a.Zero(in.count)
			a.Zero(in.used)
			if len(prefix) > 0 {
				a.NotErrorIs(err, ErrIdle)
				a.Nil(in.aead)
				a.ErrorIs(s.send(chat, nil), ErrRetired)
				return
			}
			a.ErrorIs(err, ErrIdle)
			a.NoError(reader.SetReadDeadline(time.Time{}))
			sent := asyncSend(func() error { return c.send(chat, []byte("first")) })
			got, err := s.read(false)
			a.NoError(err)
			a.NoError(<-sent)
			a.EqualValues(1, got.metadata.Sequence)
		})
	}
}

func TestFramingFailureIsTerminal(t *testing.T) {
	for _, prefix := range [][]byte{nil, {1}, {0, 0}, {255, 255}, {2, 16}, {2, 16, 1}, {0, 1}, {2, 15}, {2, 17}} {
		a := require.New(t)
		c, s := connected(t)
		w := c.wire.(stream)
		done := asyncSend(func() error {
			defer w.Close()
			if prefix != nil {
				_, err := w.Write(prefix)
				return err
			}
			return nil
		})
		rec, err := s.read(false)
		a.Error(err)
		a.NotErrorIs(err, ErrIdle)
		a.NotErrorIs(err, ErrPeerClose)
		a.Zero(rec)
		a.NoError(<-done)
		a.ErrorIs(s.send(chat, nil), ErrRetired)
	}
}

// Exercise only the unchanged RFC009 field 3 and Message field 1.
// No service handshake or caller is selected by this test carrier.
type messagePipe struct {
	send, recv chan []byte
	done       <-chan struct{}
	close      func()
}

func (p messagePipe) writeFrame(data []byte) (int, error) {
	raw, err := relaywire.Marshal(relaywire.Message{Data: data})
	if err != nil {
		return 0, err
	}
	select {
	case <-p.done:
		return 0, io.ErrClosedPipe
	case p.send <- raw:
		return len(data), nil
	}
}

func (p messagePipe) readFrame(accept func(int) bool) ([]byte, error) {
	var raw []byte
	select {
	case raw = <-p.recv:
	case <-p.done:
		return nil, io.ErrClosedPipe
	}
	frame, err := relaywire.Parse(raw)
	msg, ok := frame.(relaywire.Message)
	if err != nil || !ok || !accept(len(msg.Data)) {
		return nil, ErrFrame
	}
	return msg.Data, nil
}

func (p messagePipe) Close() error {
	p.close()
	return nil
}

func tcpStreams(t testing.TB) (carrier, func() carrier) {
	t.Helper()
	a := require.New(t)
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	a.NoError(err)
	t.Cleanup(func() { _ = l.Close() })
	deadline := time.Now().Add(10 * time.Second)
	a.NoError(l.SetDeadline(deadline))
	d := net.Dialer{Deadline: deadline}
	c, err := d.DialContext(t.Context(), "tcp4", l.Addr().String())
	a.NoError(err)
	t.Cleanup(func() { _ = c.Close() })
	a.NoError(c.SetDeadline(deadline))
	return stream{c}, func() carrier {
		s, err := l.Accept()
		a.NoError(err)
		t.Cleanup(func() { _ = s.Close() })
		a.NoError(s.SetDeadline(deadline))
		return stream{s}
	}
}

// Use the existing UDP path with actual KCP endpoints on loopback.
// The listener accepts only after the first DATA packet.
func kcpStreams(t testing.TB) (carrier, func() carrier) {
	t.Helper()
	a := require.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	host := func() *net.UDPConn {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		a.NoError(err)
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	srv, err := udppath.NewServer(host(), udppath.Config{})
	a.NoError(err)
	t.Cleanup(func() { _ = srv.Close() })
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	t.Cleanup(func() { stop() })
	client, err := udppath.Dial(ctx, host(), srv.Addr().(*net.UDPAddr).AddrPort(), udppath.Config{})
	a.NoError(err)
	wrap := func(p *udppath.Path) carrier {
		t.Cleanup(func() { _ = p.Close() })
		s, err := kcp.NewConn4(p.Conv(), p.RemoteUDPAddr(), nil, 0, 0, true, p)
		a.NoError(err)
		t.Cleanup(func() { _ = s.Close() })
		s.SetMtu(udppath.KCPMTU)
		s.SetACKNoDelay(true)
		deadline, _ := ctx.Deadline()
		a.NoError(s.SetDeadline(deadline))
		p.Start()
		return stream{s}
	}
	return wrap(client), func() carrier {
		p, err := srv.Accept()
		a.NoError(err)
		return wrap(p)
	}
}

func relayMessages(testing.TB) (carrier, func() carrier) {
	l, r := make(chan []byte, 1), make(chan []byte, 1)
	done := make(chan struct{})
	stop := sync.OnceFunc(func() { close(done) })
	return messagePipe{l, r, done, stop}, func() carrier { return messagePipe{r, l, done, stop} }
}

func TestRecordedCarriers(t *testing.T) {
	for name, pair := range map[string]func(testing.TB) (carrier, func() carrier){
		"TCP": tcpStreams, "KCP": kcpStreams, "relay-Message": relayMessages,
		"broker-KCP": brokerRecordedStreams,
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			c, accept := pair(t)
			var s carrier
			transfer := func(fromClient bool, raw []byte) []byte {
				src, dst := c, s
				if !fromClient {
					src, dst = s, c
				}
				n, err := src.writeFrame(raw)
				a.NoError(err)
				a.Equal(len(raw), n)
				if dst == nil {
					s = accept()
					dst = s
				}
				got, err := dst.readFrame(func(n int) bool { return n == len(raw) })
				a.NoError(err)
				a.Equal(raw, got)
				return got
			}
			v := recorded(t)
			v.Input = maps.Clone(v.Input)
			for _, name := range []string{"client_hello", "server_hello", "responder_wire", "initiator_wire", "confirm_wire"} {
				got := transfer(name == "client_hello" || name == "initiator_wire", v.input(t, name))
				v.Input[name+"_hex"] = hex.EncodeToString(got)
			}
			v.checkHello(t)
			v.checkKeys(t, v.replay(t, confirm))
			streams := recordedStreams(t)
			for _, tc := range readVectors[recordVector](t, "records", nil) {
				forward := tc.Input.Direction == c2s
				wire := fromHex(t, tc.Expected.Wire)
				receiver := streams[tc.Input.Direction]
				reject := func(d direction, wire []byte) {
					t.Helper()
					count, used := d.count, d.used
					got := transfer(forward, wire)
					rec, err := d.open(receiver.key.Identity(), got, true)
					a.ErrorIs(err, ErrRecordAuth)
					a.Zero(rec)
					a.Equal(count, d.count)
					a.Equal(used, d.used)
				}
				corrupt := bytes.Clone(wire)
				corrupt[len(corrupt)-1] ^= 1
				reject(*receiver.direction, corrupt)
				if tc.Input.Sequence > 1 {
					behind := *receiver.direction
					behind.count, behind.used = 0, 0
					reject(behind, wire)
				}
				got := transfer(forward, wire)
				rec, err := receiver.direction.open(receiver.key.Identity(), got, false)
				a.NoError(err)
				a.Equal(tc.Input.Sequence, rec.metadata.Sequence)
				a.EqualValues(tc.Input.Route, rec.metadata.Route)
				a.Equal(tc.Input.Data, hex.EncodeToString(rec.data))
				reject(*receiver.direction, wire)
			}
			// A fresh key pair, independent of the frozen transcript.
			sender, receiver := newDirections(t)
			key := freshKey(t)
			data := bytes.Repeat([]byte{42}, maxPlaintext-512)
			plain, err := sender.prepare(key, chat, data, time.Now())
			a.NoError(err)
			wire, err := sender.seal(plain)
			a.NoError(err)
			a.Len(wire, maxRecord)
			got, err := receiver.open(key.Identity(), transfer(true, wire), false)
			a.NoError(err)
			a.Equal(data, got.data)
		})
	}
}
