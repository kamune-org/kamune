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

type clockV3 struct {
	mu  sync.Mutex
	now time.Time
	// Endpoint tests use time.Now inside the synctest bubble from
	// setup onward. All other fixtures advance the clock explicitly.
	source func() time.Time
}

func timeV3() *clockV3 {
	return &clockV3{now: time.Unix(1800000059, 0).UTC()}
}

func (c *clockV3) Now() time.Time {
	if c.source != nil {
		return c.source()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clockV3) move(d time.Duration) {
	if c.source != nil {
		panic("cannot move a shared test clock")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

var (
	clientAddrV3 = netip.MustParseAddrPort("192.0.2.1:2001")
	serverAddrV3 = netip.MustParseAddrPort("198.51.100.1:3001")
	otherAddrV3  = netip.MustParseAddrPort("192.0.2.1:2002")
)

func packetV3(t testing.TB, raw []byte) v3Packet {
	t.Helper()
	p, err := parseV3(raw)
	require.New(t).NoError(err)
	return p
}

func wireV3(t testing.TB) (*clockV3, *v3Cookies, v3Challenge, [][]byte, [][]byte) {
	t.Helper()
	a := require.New(t)
	now := timeV3()
	r := &v3Cookies{clock: now}
	t.Cleanup(r.close)
	id := v3ID{1, 2, 3, 4, 5}
	c := bytes.Repeat([]byte{2}, 1265)
	s := bytes.Repeat([]byte{2}, 6592)
	copy(c[1:], id[:])
	copy(s[1:], id[:])
	h := v3Challenge{p: probeV3(id, commitmentV3(c))}
	b, err := r.issue(clientAddrV3, h.p[:])
	a.NoError(err)
	h.b = [60]byte(b)
	f, err := h.fragments(v3Client, c)
	a.NoError(err)
	g, err := h.fragments(v3Server, s)
	a.NoError(err)
	return now, r, h, f, g
}

func TestV3Datagrams(t *testing.T) {
	a := require.New(t)
	_, _, h, f, g := wireV3(t)
	a.Equal([]byte("KBRK\x03\x01"), h.p[:6])
	a.Equal([]byte{192, 0, 2, 1, 7, 209}, h.b[22:28])
	a.Len(f, 2)
	a.Len(g, 7)
	id := h.id()
	confirm := make([]byte, 86)
	putHeaderV3(confirm, 5, id)
	ready := make([]byte, 86)
	putHeaderV3(ready, 6, id)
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
		p := packetV3(t, raw)
		a.Equal(id, p.id)
		a.Equal(raw[5], p.kind)
		for i := range len(raw) {
			_, err := parseV3(raw[:i])
			a.ErrorIs(err, errV3Wire)
		}
		_, err := parseV3(append(bytes.Clone(raw), 0))
		a.ErrorIs(err, errV3Wire)
		bad := bytes.Clone(raw)
		for _, v := range []byte{0, 1, 2, 4, 0xff} {
			bad[4] = v
			_, err = parseV3(bad)
			a.ErrorIs(err, errV3Version)
		}
		bad[4] = 3
		clear(bad[6:22])
		_, err = parseV3(bad)
		a.ErrorIs(err, errV3Wire)
		bad = bytes.Clone(raw)
		bad[0] ^= 1
		_, err = parseV3(bad)
		a.ErrorIs(err, errV3Wire)
		bad[5] = 99
		bad[0] = 'K'
		_, err = parseV3(bad)
		a.ErrorIs(err, errV3Wire)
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
		_, err := parseV3(bad)
		a.ErrorIs(err, errV3Wire)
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
				_, err := parseV3(bad)
				a.ErrorIs(err, errV3Wire)
			}
			bad := bytes.Clone(raw)
			if i == len(pair.flight)-1 {
				bad[start] = 0
			} else {
				bad[start] = byte(len(pair.flight) - 1)
			}
			_, err := parseV3(bad)
			a.ErrorIs(err, errV3Wire)
		}
	}
	record := make([]byte, 1233)
	putHeaderV3(record, 7, id)
	_, err := parseV3(record[:1232])
	a.ErrorIs(err, errV3Wire)
	record[29] = 1
	packetV3(t, record[:1232])
	packetV3(t, record[:47])
	for _, n := range []int{46, 1233} {
		_, err = parseV3(record[:n])
		a.ErrorIs(err, errV3Wire)
	}
}

func TestV3CookieValidation(t *testing.T) {
	a := require.New(t)
	now, r, h, f, _ := wireV3(t)
	for _, addr := range []netip.AddrPort{
		{}, netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("[::1]:1"),
		netip.MustParseAddrPort("[::ffff:192.0.2.1]:2001"),
	} {
		b, err := r.issue(addr, h.p[:])
		a.ErrorIs(err, errV3Source)
		a.Nil(b)
	}
	for _, raw := range [][]byte{nil, h.p[:86], h.b[:], f[0]} {
		b, err := r.issue(clientAddrV3, raw)
		a.Error(err)
		a.Nil(b)
	}
	b, err := r.issue(clientAddrV3, h.p[:])
	a.NoError(err)
	a.Equal(h.b[:], b)
	p := packetV3(t, f[0])
	for _, addr := range []netip.AddrPort{serverAddrV3, otherAddrV3} {
		_, err = r.authenticate(addr, p)
		a.ErrorIs(err, errV3Source)
	}
	for _, offset := range []int{6, 22, 27, 28, 35, 36, 59, 60, 123} {
		bad := bytes.Clone(f[0])
		bad[offset] ^= 1
		_, err = r.authenticate(readAddressV3(bad[22:]), packetV3(t, bad))
		a.ErrorIs(err, errV3Cookie)
	}
	other := &v3Cookies{clock: now}
	defer other.close()
	_, err = other.issue(clientAddrV3, h.p[:])
	a.NoError(err)
	_, err = other.authenticate(clientAddrV3, p)
	a.ErrorIs(err, errV3Cookie)
	now.move(time.Second)
	b, err = r.issue(clientAddrV3, h.p[:])
	a.NoError(err)
	a.NotEqual(h.b[:], b)
	a.NotEqual(r.keys[0].secret, r.keys[1].secret)
	for _, d := range []time.Duration{0, 58*time.Second + 999*time.Millisecond} {
		now.move(d)
		got, err := r.authenticate(clientAddrV3, p)
		a.NoError(err)
		a.Equal(h, got)
	}
	now.move(time.Millisecond)
	_, err = r.authenticate(clientAddrV3, p)
	a.ErrorIs(err, errV3Cookie)
	now.move(4 * time.Minute)
	_, err = r.authenticate(clientAddrV3, p)
	a.ErrorIs(err, errV3Cookie)
	a.Zero(r.keys)
	_, err = r.issue(clientAddrV3, h.p[:])
	a.NoError(err)
	now.move(-time.Second)
	_, err = r.issue(clientAddrV3, h.p[:])
	a.ErrorIs(err, errV3Clock)
	a.Zero(r.keys)
	r.close()
	_, err = r.issue(clientAddrV3, h.p[:])
	a.ErrorIs(err, errV3Closed)
}

func TestV3CookieFutureAndRollback(t *testing.T) {
	a := require.New(t)
	now, r, h, f, _ := wireV3(t)
	p := packetV3(t, f[0])
	bad := bytes.Clone(f[0])
	binary.BigEndian.PutUint64(bad[28:], ^uint64(0))
	_, err := r.authenticate(clientAddrV3, packetV3(t, bad))
	a.ErrorIs(err, errV3Cookie)
	now.move(-time.Second)
	_, err = r.authenticate(clientAddrV3, p)
	a.ErrorIs(err, errV3Clock)
	now.move(time.Second)
	b, err := r.issue(clientAddrV3, h.p[:])
	a.NoError(err)
	a.NotEqual(h.b[:], b)
	_, err = r.authenticate(clientAddrV3, p)
	a.ErrorIs(err, errV3Cookie)
}

func TestV3Assembly(t *testing.T) {
	for _, kind := range []byte{v3Client, v3Server} {
		t.Run(map[byte]string{3: "client", 4: "broker"}[kind], func(t *testing.T) {
			a := require.New(t)
			_, r, h, c, s := wireV3(t)
			source, flight, offset, total := clientAddrV3, c, 128, 1265
			if kind == v3Server {
				source, flight, offset, total = serverAddrV3, s, 26, 6592
			}
			fresh := func() *v3Assembly { return &v3Assembly{source: source, id: h.id(), kind: kind} }
			buf := fresh()
			first := flight[0]
			_, err := buf.add(otherAddrV3, packetV3(t, first), r)
			a.ErrorIs(err, errV3Source)
			bad := bytes.Clone(first)
			bad[6] ^= 1
			_, err = buf.add(source, packetV3(t, bad), r)
			a.ErrorIs(err, errV3Flight)
			_, err = buf.add(source, packetV3(t, h.p[:]), r)
			a.ErrorIs(err, errV3Flight)
			a.Nil(buf.body)
			for i := len(flight) - 1; i >= 0; i-- {
				raw := bytes.Clone(flight[i])
				for j := range 2 {
					done, err := buf.add(source, packetV3(t, raw), r)
					a.NoError(err)
					a.Equal(i == 0 && j == 0, done)
				}
				clear(raw)
			}
			a.Len(buf.body, total)
			a.Equal(total, cap(buf.body))
			a.Equal(bytes.Repeat([]byte{2}, total-17), buf.body[17:])
			if kind == v3Client {
				a.Equal(h, buf.challenge)
			}
			for _, idx := range []int{0, 1, 16, 33} {
				if idx == 33 && kind == v3Server {
					continue
				}
				buf = fresh()
				for i, raw := range flight {
					in := bytes.Clone(raw)
					if i == 0 {
						in[offset+idx] ^= 1
					}
					done, err := buf.add(source, packetV3(t, in), r)
					a.False(done)
					if i < len(flight)-1 {
						a.NoError(err)
						continue
					}
					if idx == 33 {
						a.ErrorIs(err, errV3Commitment)
					} else {
						a.ErrorIs(err, errV3Wire)
					}
					a.Zero(*buf)
				}
			}
			buf = fresh()
			_, err = buf.add(source, packetV3(t, first), r)
			a.NoError(err)
			bad = bytes.Clone(first)
			bad[offset+10] ^= 1
			_, err = buf.add(source, packetV3(t, bad), r)
			a.ErrorIs(err, errV3Conflict)
			a.Zero(*buf)
			_, err = buf.add(source, packetV3(t, first), r)
			a.ErrorIs(err, errV3Closed)
		})
	}
}

func TestV3AssemblyRequiresOneChallenge(t *testing.T) {
	a := require.New(t)
	now, r, h, c, _ := wireV3(t)
	buf := v3Assembly{source: clientAddrV3, id: h.id(), kind: v3Client}
	bad := bytes.Clone(c[0])
	bad[54] ^= 1
	_, err := buf.add(clientAddrV3, packetV3(t, bad), r)
	a.ErrorIs(err, errV3Cookie)
	a.Nil(buf.body)
	a.Zero(buf.challenge)
	_, err = buf.add(clientAddrV3, packetV3(t, c[0]), r)
	a.NoError(err)
	first := bytes.Clone(buf.body)
	bad = bytes.Clone(c[1])
	bad[36] ^= 1
	_, err = buf.add(clientAddrV3, packetV3(t, bad), r)
	a.ErrorIs(err, errV3Cookie)
	a.Equal(first, buf.body)
	a.Equal(byte(1), buf.seen)
	now.move(time.Second)
	b, err := r.issue(clientAddrV3, h.p[:])
	a.NoError(err)
	copy(bad[22:60], b[22:])
	_, err = buf.add(clientAddrV3, packetV3(t, bad), r)
	a.ErrorIs(err, errV3Conflict)
	a.Zero(buf)
}

func FuzzV3Packet(f *testing.F) {
	_, _, h, c, s := wireV3(f)
	f.Add([]byte("KBRK\x01\x01"))
	f.Add(h.p[:])
	f.Add(h.b[:])
	for _, raw := range append(c, s...) {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := parseV3(raw)
		if err != nil {
			if p.raw != nil {
				t.Fatal("invalid packet left dispatch state")
			}
			return
		}
		if len(raw) < 22 || len(raw) > 1232 || !bytes.Equal(raw[:5], []byte("KBRK\x03")) ||
			p.id == (v3ID{}) || p.id != v3ID(raw[6:22]) || p.kind != raw[5] {
			t.Fatal("wrong header")
		}
		switch p.kind {
		case v3Client, v3Server:
			n, off, total := 2, 128, 1265
			if p.kind == v3Server {
				n, off, total = 7, 26, 6592
			}
			i := int(raw[off-4])
			if i >= n || int(raw[off-3]) != n || int(binary.BigEndian.Uint16(raw[off-2:])) != total ||
				len(raw[off:]) != min(1024, total-1024*i) {
				t.Fatal("alternate split accepted")
			}
		case v3Record:
			if len(raw) < 47 || binary.BigEndian.Uint64(raw[22:]) == 0 {
				t.Fatal("invalid record")
			}
		case v3Probe, v3Cookie, v3Confirm, v3Ready:
			if len(raw) != [7]int{0, 87, 60, 0, 0, 86, 86}[p.kind] {
				t.Fatal("wrong control length")
			}
		default:
			t.Fatal("unknown packet")
		}
	})
}
