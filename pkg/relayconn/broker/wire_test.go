package broker

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
	// Endpoint tests use time.Now inside the synctest bubble from
	// setup onward. All other fixtures advance the clock explicitly.
	source func() time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Unix(1800000059, 0).UTC()}
}

func (c *testClock) Now() time.Time {
	if c.source != nil {
		return c.source()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) move(d time.Duration) {
	if c.source != nil {
		panic("cannot move a shared test clock")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

var (
	clientAddr = netip.MustParseAddrPort("192.0.2.1:2001")
	serverAddr = netip.MustParseAddrPort("198.51.100.1:3001")
	otherAddr  = netip.MustParseAddrPort("192.0.2.1:2002")
)

func testPacket(t testing.TB, raw []byte) wirePacket {
	t.Helper()
	p, err := parse(raw)
	require.New(t).NoError(err)
	return p
}

func wire(t testing.TB) (*testClock, *cookieKeys, setupChallenge, [][]byte, [][]byte) {
	t.Helper()
	a := require.New(t)
	now := newTestClock()
	r := &cookieKeys{clock: now}
	t.Cleanup(r.close)
	id := wireID{1, 2, 3, 4, 5}
	c := bytes.Repeat([]byte{2}, 1265)
	s := bytes.Repeat([]byte{2}, 6592)
	copy(c[1:], id[:])
	copy(s[1:], id[:])
	h := setupChallenge{p: encodeProbe(id, commitment(c))}
	b, err := r.issue(clientAddr, h.p[:])
	a.NoError(err)
	h.b = [60]byte(b)
	f, err := h.fragments(kindClient, c)
	a.NoError(err)
	g, err := h.fragments(kindServer, s)
	a.NoError(err)
	return now, r, h, f, g
}

func TestDatagrams(t *testing.T) {
	a := require.New(t)
	_, _, h, f, g := wire(t)
	a.Equal([]byte("KBRK\x03\x01"), h.p[:6])
	a.Equal([]byte{192, 0, 2, 1, 7, 209}, h.b[22:28])
	a.Len(f, 2)
	a.Len(g, 7)
	id := h.id()
	confirm := make([]byte, 86)
	putHeader(confirm, 5, id)
	ready := make([]byte, 86)
	putHeader(ready, 6, id)
	ready[22] = 1
	all := [][]byte{h.p[:], h.b[:]}
	all = append(all, f...)
	all = append(all, g...)
	all = append(all, confirm, ready)
	lengths := []int{87, 60, 1152, 369, 1050, 1050, 1050, 1050, 1050, 1050, 474, 86, 86}
	a.Len(all, 13)
	total := 0
	for index, raw := range all {
		a.Len(raw, lengths[index])
		total += len(raw)
		p := testPacket(t, raw)
		a.Equal(id, p.id)
		a.Equal(raw[5], p.kind)
		for i := range len(raw) {
			_, err := parse(raw[:i])
			a.ErrorIs(err, errWire)
		}
		_, err := parse(append(bytes.Clone(raw), 0))
		a.ErrorIs(err, errWire)
		bad := bytes.Clone(raw)
		for _, v := range []byte{0, 1, 2, 4, 0xff} {
			bad[4] = v
			_, err = parse(bad)
			a.ErrorIs(err, errVersion)
		}
		bad[4] = 3
		clear(bad[6:22])
		_, err = parse(bad)
		a.ErrorIs(err, errWire)
		bad = bytes.Clone(raw)
		bad[0] ^= 1
		_, err = parse(bad)
		a.ErrorIs(err, errWire)
		bad[5] = 99
		bad[0] = 'K'
		_, err = parse(bad)
		a.ErrorIs(err, errWire)
	}
	a.Equal(8614, total)
	for _, x := range []struct {
		raw        []byte
		start, end int
	}{
		{h.p[:], 22, 23}, {h.b[:], 26, 28}, {f[0], 26, 28}, {ready, 22, 38},
	} {
		bad := bytes.Clone(x.raw)
		clear(bad[x.start:x.end])
		_, err := parse(bad)
		a.ErrorIs(err, errWire)
	}
	for _, pair := range []struct {
		flight     [][]byte
		off, total int
	}{
		{f, 128, 1265}, {g, 26, 6592},
	} {
		for i, raw := range pair.flight {
			start := pair.off - 4
			a.Equal([]byte{byte(i), byte(len(pair.flight)), byte(pair.total >> 8), byte(pair.total)}, raw[start:pair.off])
			for off := range 4 {
				bad := bytes.Clone(raw)
				bad[start+off] = 0xfe
				_, err := parse(bad)
				a.ErrorIs(err, errWire)
			}
			bad := bytes.Clone(raw)
			if i == len(pair.flight)-1 {
				bad[start] = 0
			} else {
				bad[start] = byte(len(pair.flight) - 1)
			}
			_, err := parse(bad)
			a.ErrorIs(err, errWire)
		}
	}
	record := make([]byte, 1233)
	putHeader(record, 7, id)
	_, err := parse(record[:1232])
	a.ErrorIs(err, errWire)
	record[29] = 1
	testPacket(t, record[:1232])
	testPacket(t, record[:47])
	for _, n := range []int{46, 1233} {
		_, err = parse(record[:n])
		a.ErrorIs(err, errWire)
	}
}

func TestCookieValidation(t *testing.T) {
	a := require.New(t)
	now, r, h, f, _ := wire(t)
	for _, addr := range []netip.AddrPort{
		{}, netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("[::1]:1"),
		netip.MustParseAddrPort("[::ffff:192.0.2.1]:2001"),
	} {
		b, err := r.issue(addr, h.p[:])
		a.ErrorIs(err, errSource)
		a.Nil(b)
	}
	for _, raw := range [][]byte{nil, h.p[:86], h.b[:], f[0]} {
		b, err := r.issue(clientAddr, raw)
		a.Error(err)
		a.Nil(b)
	}
	b, err := r.issue(clientAddr, h.p[:])
	a.NoError(err)
	a.Equal(h.b[:], b)
	p := testPacket(t, f[0])
	for _, addr := range []netip.AddrPort{serverAddr, otherAddr} {
		_, err = r.authenticate(addr, p)
		a.ErrorIs(err, errSource)
	}
	for _, offset := range []int{6, 22, 27, 28, 35, 36, 59, 60, 123} {
		bad := bytes.Clone(f[0])
		bad[offset] ^= 1
		_, err = r.authenticate(readAddress(bad[22:]), testPacket(t, bad))
		a.ErrorIs(err, errCookie)
	}
	other := &cookieKeys{clock: now}
	defer other.close()
	_, err = other.issue(clientAddr, h.p[:])
	a.NoError(err)
	_, err = other.authenticate(clientAddr, p)
	a.ErrorIs(err, errCookie)
	now.move(time.Second)
	b, err = r.issue(clientAddr, h.p[:])
	a.NoError(err)
	a.NotEqual(h.b[:], b)
	a.NotEqual(r.keys[0].secret, r.keys[1].secret)
	for _, d := range []time.Duration{0, 58*time.Second + 999*time.Millisecond} {
		now.move(d)
		got, err := r.authenticate(clientAddr, p)
		a.NoError(err)
		a.Equal(h, got)
	}
	now.move(time.Millisecond)
	_, err = r.authenticate(clientAddr, p)
	a.ErrorIs(err, errCookie)
	now.move(4 * time.Minute)
	_, err = r.authenticate(clientAddr, p)
	a.ErrorIs(err, errCookie)
	a.Zero(r.keys)
	_, err = r.issue(clientAddr, h.p[:])
	a.NoError(err)
	now.move(-time.Second)
	_, err = r.issue(clientAddr, h.p[:])
	a.ErrorIs(err, errClock)
	a.Zero(r.keys)
	r.close()
	_, err = r.issue(clientAddr, h.p[:])
	a.ErrorIs(err, errClosed)
}

func TestCookieFutureAndRollback(t *testing.T) {
	a := require.New(t)
	now, r, h, f, _ := wire(t)
	p := testPacket(t, f[0])
	bad := bytes.Clone(f[0])
	binary.BigEndian.PutUint64(bad[28:], ^uint64(0))
	_, err := r.authenticate(clientAddr, testPacket(t, bad))
	a.ErrorIs(err, errCookie)
	now.move(-time.Second)
	_, err = r.authenticate(clientAddr, p)
	a.ErrorIs(err, errClock)
	now.move(time.Second)
	b, err := r.issue(clientAddr, h.p[:])
	a.NoError(err)
	a.NotEqual(h.b[:], b)
	_, err = r.authenticate(clientAddr, p)
	a.ErrorIs(err, errCookie)
}

func TestAssembly(t *testing.T) {
	for _, kind := range []byte{kindClient, kindServer} {
		t.Run(map[byte]string{3: "client", 4: "broker"}[kind], func(t *testing.T) {
			a := require.New(t)
			_, r, h, c, s := wire(t)
			source, flight, offset, total := clientAddr, c, 128, 1265
			if kind == kindServer {
				source, flight, offset, total = serverAddr, s, 26, 6592
			}
			fresh := func() *assembly { return &assembly{source: source, id: h.id(), kind: kind} }
			buf := fresh()
			first := flight[0]
			_, err := buf.add(otherAddr, testPacket(t, first), r)
			a.ErrorIs(err, errSource)
			bad := bytes.Clone(first)
			bad[6] ^= 1
			_, err = buf.add(source, testPacket(t, bad), r)
			a.ErrorIs(err, errFlight)
			_, err = buf.add(source, testPacket(t, h.p[:]), r)
			a.ErrorIs(err, errFlight)
			a.Nil(buf.body)
			for i := len(flight) - 1; i >= 0; i-- {
				raw := bytes.Clone(flight[i])
				for j := range 2 {
					done, err := buf.add(source, testPacket(t, raw), r)
					a.NoError(err)
					a.Equal(i == 0 && j == 0, done)
				}
				clear(raw)
			}
			a.Len(buf.body, total)
			a.Equal(total, cap(buf.body))
			a.Equal(bytes.Repeat([]byte{2}, total-17), buf.body[17:])
			if kind == kindClient {
				a.Equal(h, buf.challenge)
			}
			for _, idx := range []int{0, 1, 16, 33} {
				if idx == 33 && kind == kindServer {
					continue
				}
				buf = fresh()
				for i, raw := range flight {
					in := bytes.Clone(raw)
					if i == 0 {
						in[offset+idx] ^= 1
					}
					done, err := buf.add(source, testPacket(t, in), r)
					a.False(done)
					if i < len(flight)-1 {
						a.NoError(err)
						continue
					}
					if idx == 33 {
						a.ErrorIs(err, errCommitment)
					} else {
						a.ErrorIs(err, errWire)
					}
					a.Zero(*buf)
				}
			}
			buf = fresh()
			_, err = buf.add(source, testPacket(t, first), r)
			a.NoError(err)
			bad = bytes.Clone(first)
			bad[offset+10] ^= 1
			_, err = buf.add(source, testPacket(t, bad), r)
			a.ErrorIs(err, errConflict)
			a.Zero(*buf)
			_, err = buf.add(source, testPacket(t, first), r)
			a.ErrorIs(err, errClosed)
		})
	}
}

func TestAssemblyRequiresOneChallenge(t *testing.T) {
	a := require.New(t)
	now, r, h, c, _ := wire(t)
	buf := assembly{source: clientAddr, id: h.id(), kind: kindClient}
	bad := bytes.Clone(c[0])
	bad[54] ^= 1
	_, err := buf.add(clientAddr, testPacket(t, bad), r)
	a.ErrorIs(err, errCookie)
	a.Nil(buf.body)
	a.Zero(buf.challenge)
	_, err = buf.add(clientAddr, testPacket(t, c[0]), r)
	a.NoError(err)
	first := bytes.Clone(buf.body)
	bad = bytes.Clone(c[1])
	bad[36] ^= 1
	_, err = buf.add(clientAddr, testPacket(t, bad), r)
	a.ErrorIs(err, errCookie)
	a.Equal(first, buf.body)
	a.Equal(byte(1), buf.seen)
	now.move(time.Second)
	b, err := r.issue(clientAddr, h.p[:])
	a.NoError(err)
	copy(bad[22:60], b[22:])
	_, err = buf.add(clientAddr, testPacket(t, bad), r)
	a.ErrorIs(err, errConflict)
	a.Zero(buf)
}

func FuzzPacket(f *testing.F) {
	_, _, h, c, s := wire(f)
	f.Add([]byte("KBRK\x01\x01"))
	f.Add(h.p[:])
	f.Add(h.b[:])
	for _, raw := range append(c, s...) {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := parse(raw)
		if err != nil {
			if p.raw != nil {
				t.Fatal("invalid packet left dispatch state")
			}
			return
		}
		if len(raw) < 22 || len(raw) > 1232 || !bytes.Equal(raw[:5], []byte("KBRK\x03")) ||
			p.id == (wireID{}) || p.id != wireID(raw[6:22]) || p.kind != raw[5] {
			t.Fatal("wrong header")
		}
		switch p.kind {
		case kindClient, kindServer:
			n, off, total := 2, 128, 1265
			if p.kind == kindServer {
				n, off, total = 7, 26, 6592
			}
			i := int(raw[off-4])
			if i >= n || int(raw[off-3]) != n || int(binary.BigEndian.Uint16(raw[off-2:])) != total ||
				len(raw[off:]) != min(1024, total-1024*i) {
				t.Fatal("alternate split accepted")
			}
		case kindRecord:
			if len(raw) < 47 || binary.BigEndian.Uint64(raw[22:]) == 0 {
				t.Fatal("invalid record")
			}
		case kindProbe, kindCookie, kindConfirm, kindReady:
			if len(raw) != [7]int{0, 87, 60, 0, 0, 86, 86}[p.kind] {
				t.Fatal("wrong control length")
			}
		default:
			t.Fatal("unknown packet")
		}
	})
}
