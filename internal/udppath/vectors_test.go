package udppath

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/udppath/udptest"
)

func TestPathComponents(t *testing.T) {
	a := require.New(t)
	raw, err := os.ReadFile("../../docs/rfc/testdata/v3/components.json")
	a.NoError(err)
	var vectors struct {
		Format string `json:"format"`
		Cases  []struct {
			ID    string `json:"id"`
			Input struct {
				Secret  string `json:"secret_hex"`
				CID     string `json:"cid_hex"`
				Source  string `json:"source_hex"`
				Issued  int64  `json:"issued_s,string"`
				Header  string `json:"header_hex"`
				Padding int    `json:"zero_tail_bytes,string"`
			} `json:"input"`
			Expected struct {
				Packet string `json:"packet_hex"`
				Action string `json:"action"`
				Reply  *bool  `json:"reply"`
			} `json:"expected"`
		} `json:"cases"`
	}
	a.NoError(json.Unmarshal(raw, &vectors))
	a.Equal("kamune-vectors/1", vectors.Format)
	var seen []string
	for _, tc := range vectors.Cases {
		if tc.ID != "path.cookie" && tc.ID != "path.reserved" {
			continue
		}
		seen = append(seen, tc.ID)
		t.Run(tc.ID, func(t *testing.T) {
			a := require.New(t)
			decode := func(s string, n int) []byte {
				b, err := hex.DecodeString(s)
				a.NoError(err)
				a.Len(b, n)
				return b
			}
			in := tc.Input
			cid := decode(in.CID, 4)
			if tc.ID == "path.cookie" {
				id := binary.BigEndian.Uint32(cid)
				addr := decode(in.Source, 18)
				ip := netip.AddrFrom16([16]byte(addr[:16])).Unmap()
				src := netip.AddrPortFrom(ip, binary.BigEndian.Uint16(addr[16:]))
				secret := decode(in.Secret, 32)
				issued := time.Unix(in.Issued, 0)
				cookie := makeCookie(secret, issued, id, src)
				want := decode(tc.Expected.Packet, CookieSize)
				a.Equal(want, encodeCookie(id, cookie))
				m, err := parseCookie(want)
				a.NoError(err)
				a.Equal(id, m.cid)
				a.True(validCookie(secret, m.cookie, m.cid, src, issued))
				return
			}

			a.Equal("drop", tc.Expected.Action)
			a.NotNil(tc.Expected.Reply)
			a.False(*tc.Expected.Reply)
			a.Equal(HelloSize-8, in.Padding)
			pkt := append(decode(in.Header, 4), cid...)
			pkt = append(pkt, make([]byte, in.Padding)...)
			a.False(validPacket(pkt))
			_, err := parseHello(pkt)
			a.ErrorIs(err, errMalformed)

			n := udptest.New()
			s := startServer(t, n, "203.0.113.10:0", Config{Clock: testClock()})
			c := newRawClient(t, n, "192.0.2.11", listenAddr(s))
			c.send(pkt)
			// A valid HELLO on the same socket is a barrier for the reader.
			_, ok := c.cookie(1)
			a.True(ok)
			a.Equal(uint64(1), s.Stats().Malformed)
			a.Equal(uint64(1), s.Stats().Hello)
			a.Zero(s.pathCount())
		})
	}
	a.ElementsMatch([]string{"path.cookie", "path.reserved"}, seen)
}
