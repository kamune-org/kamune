package invitation

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/serviceaddr"
)

const testDP = "?dp=d1-p52hcgkespoohtozylirtypnpubnu4nr2mv66c63a3tkzpvosara"

func testPayload(t testing.TB, host string) payload {
	t.Helper()
	a := require.New(t)
	e, err := serviceaddr.ParseShared(host + testDP)
	a.NoError(err)
	return payload{
		endpoint: e, ticket: token{raw: [32]byte{8, 4, 1}},
		instance: [16]byte{15: 1}, inviter: [32]byte{31: 42},
		window: lifetime{epoch, epoch + 600},
	}
}

func longest() string {
	const head = "wss://relay.example:443/"
	return head + strings.Repeat("a", 512-len(head)-len(testDP))
}

func TestMaximumInvitation(t *testing.T) {
	a := require.New(t)
	a.Equal(613, maxPayload)
	a.Equal(834, maxLink)
	original := testPayload(t, longest())
	a.Len(original.endpoint.String(), 512)
	raw, err := original.encode()
	a.NoError(err)
	a.Len(raw, 613)
	a.Equal([]byte{1, 3, 4, 2, 0}, raw[:5])
	a.Equal(original.endpoint.String(), string(raw[5:517]))
	a.Equal(original.instance[:], raw[517:533])
	a.Equal(original.ticket.raw[:], raw[533:565])
	a.Equal(original.inviter[:], raw[565:597])
	a.Equal(uint64(epoch), binary.BigEndian.Uint64(raw[597:605]))
	a.Equal(uint64(epoch+600), binary.BigEndian.Uint64(raw[605:613]))
	read, err := decodePayload(raw)
	a.NoError(err)
	clear(raw)
	a.Equal(original, read)
	text, err := read.link()
	a.NoError(err)
	a.Len(text, 834)
	source := testTime()
	at := source.sample(0, 0)
	got, d, err := parseLink(text, at)
	a.NoError(err)
	a.Equal(original, got)
	a.Equal(original.instance, d.instance)
	a.Equal(original.window, d.window)
	a.ErrorIs(d.bind(at, got.instance, got.window.expiry-1), ErrAcceptance)
	got.discard()
	a.Zero(got)
	_, err = got.link()
	a.ErrorIs(err, ErrLink)
}

func TestMalformedPayload(t *testing.T) {
	a := require.New(t)
	p := testPayload(t, "tls://example.org:4111")
	raw, err := p.encode()
	a.NoError(err)
	tail := len(raw) - 96
	bad := func(input []byte, cause error) {
		t.Helper()
		got, err := decodePayload(input)
		a.ErrorIs(err, cause)
		a.Zero(got)
		link := prefix + base64.RawURLEncoding.EncodeToString(input)
		decoded, d, err := parseLink(link, testTime().sample(0, 0))
		a.ErrorIs(err, cause)
		a.Zero(decoded)
		a.Nil(d)
	}
	for i := range len(raw) {
		bad(raw[:i], ErrLink)
	}
	bad(append(bytes.Clone(raw), 0), ErrLink)
	bad(make([]byte, 614), ErrLink)
	for _, tc := range []struct {
		pos int
		b   byte
	}{
		{0, 0}, {0, 2}, {1, 2}, {1, 4}, {2, 0}, {2, 1}, {2, 3}, {2, 4}, {2, 5}, {2, 6}, {2, 255},
		{3, 255}, {4, 0}, {4, 255}, {5, 'T'}, {tail - 1, 'b'},
	} {
		in := bytes.Clone(raw)
		in[tc.pos] = tc.b
		bad(in, ErrLink)
	}
	for _, bounds := range [][2]int{{0, 16}, {16, 48}, {80, 88}, {88, 96}} {
		in := bytes.Clone(raw)
		clear(in[tail+bounds[0] : tail+bounds[1]])
		cause := ErrLink
		if bounds[0] >= 80 {
			cause = ErrLifetime
		}
		bad(in, cause)
	}
	// A zero fingerprint is a present 32-byte constraint. It cannot
	// be interpreted as missing, unlike a zero token or instance.
	p.inviter = [32]byte{}
	zero, err := p.link()
	a.NoError(err)
	got, _, err := parseLink(zero, testTime().sample(0, 0))
	a.NoError(err)
	a.Equal(p, got)
	p.endpoint = serviceaddr.Endpoint{}
	_, err = p.encode()
	a.ErrorIs(err, ErrLink)
}

func TestNoncanonicalLink(t *testing.T) {
	a := require.New(t)
	p := testPayload(t, longest())
	text, err := p.link()
	a.NoError(err)
	body := text[len(prefix):]
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, body[len(body)-1])
	a.Zero(i % 16)
	small := testPayload(t, "tcp://x:1")
	short, err := small.link()
	a.NoError(err)
	for _, s := range []string{
		"", prefix, body, "Kamune://invite/" + body, "kamune://invite#" + body,
		"kamune://INVITE/" + body, text + "=", text + "?", text + "#",
		prefix + body[:30] + "*" + body[31:], text[:len(text)-1] + string(alphabet[i+1]),
		short[:60] + "\n" + short[60:], short + "\r\n", short + "=", short + "?x", short + "#",
		strings.Repeat("a", 1<<20), short + "\x00", short + " ",
	} {
		out, d, err := parseLink(s, testTime().sample(0, 0))
		a.ErrorIs(err, ErrLink)
		a.Zero(out)
		a.Nil(d)
	}
}

func TestExpiredLinkLeavesNoCredential(t *testing.T) {
	a := require.New(t)
	p := testPayload(t, "udp://broker.example:21")
	text, err := p.link()
	a.NoError(err)
	for _, delta := range []time.Duration{-1, 0, 10*time.Minute - 1, 10 * time.Minute, 10*time.Minute + 1} {
		out, d, err := parseLink(text, testTime().sample(delta, 0))
		if delta >= 0 && delta < 10*time.Minute {
			a.NoError(err)
			a.Equal(p, out)
			a.Equal(10*time.Minute-delta, d.remaining)
			continue
		}
		a.True(errors.Is(err, ErrClock) || errors.Is(err, ErrExpired))
		a.Nil(d)
		a.Zero(out)
	}
}

func TestSecretDiagnostics(t *testing.T) {
	a := require.New(t)
	p := testPayload(t, "wss://x:123")
	var err error
	p.ticket, err = freshToken()
	a.NoError(err)
	another, err := freshToken()
	a.NoError(err)
	a.NotZero(p.ticket)
	a.NotEqual(p.ticket, another)
	for _, x := range []any{p, p.ticket, &p, &p.ticket} {
		for _, spec := range []string{"%v", "%+v", "%#v", "%x", "%q", "%s", "%d"} {
			a.Equal("[redacted]", fmt.Sprintf(spec, x))
		}
		a.Equal("[redacted]", slog.AnyValue(x).Resolve().String())
		data, err := json.Marshal(x)
		a.NoError(err)
		a.Equal(`"[redacted]"`, string(data))
	}
	p.discard()
	a.Zero(p)
}

func FuzzInvitation(f *testing.F) {
	for _, name := range []string{"tcp://example.org:123", "udp://192.0.2.1:1", longest()} {
		p := testPayload(f, name)
		wire, err := p.encode()
		require.New(f).NoError(err)
		f.Add(wire)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		a := require.New(t)
		p, err := decodePayload(raw)
		if err != nil {
			a.Zero(p)
			return
		}
		wire, err := p.encode()
		a.NoError(err)
		a.Equal(raw, wire)
		s, err := p.link()
		a.NoError(err)
		a.Equal(prefix+base64.RawURLEncoding.EncodeToString(raw), s)
		a.LessOrEqual(len(s), maxLink)
		got, d, err := parseLink(s, testTime().sample(0, 0))
		if _, expected := p.window.left(testTime().start); expected != nil {
			a.ErrorIs(err, expected)
			a.Zero(got)
			a.Nil(d)
			return
		}
		a.NoError(err)
		a.Equal(p, got)
		a.Equal(p.instance, d.instance)
	})
}

func FuzzInvitationText(f *testing.F) {
	for _, name := range []string{"tls://example.org:443", "ws://x:80/test", longest()} {
		p := testPayload(f, name)
		s, err := p.link()
		require.New(f).NoError(err)
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a := require.New(t)
		p, d, err := parseLink(s, testTime().sample(0, 0))
		if err != nil {
			a.Nil(d)
			a.Zero(p)
			return
		}
		a.NotNil(d)
		text, err := p.link()
		a.NoError(err)
		a.Equal(s, text)
		a.Equal(p.window, d.window)
	})
}

func BenchmarkInvitationParse(b *testing.B) {
	c := testTime()
	at := c.sample(0, 0)
	for name, addr := range map[string]string{"relay": "wss://relay.example:443", "maximum": longest()} {
		p := testPayload(b, addr)
		s, err := p.link()
		require.New(b).NoError(err)
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(s)))
			for b.Loop() {
				got, d, err := parseLink(s, at)
				if err != nil || got != p || d.window != p.window {
					b.Fatal("invitation failed")
				}
				got.discard()
			}
		})
	}
}
