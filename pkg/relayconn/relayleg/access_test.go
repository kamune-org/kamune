package relayleg

import (
	"bytes"
	"encoding/base32"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func testAccess(t testing.TB) (accessPolicy, string) {
	t.Helper()
	a := require.New(t)
	text, err := generateAccessKey()
	a.NoError(err)
	access, err := privateAccess(text)
	a.NoError(err)
	t.Cleanup(access.discard)
	return access, text
}

func checkRedacted(t testing.TB, value any) {
	t.Helper()
	a := require.New(t)
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
		a.Equal("[redacted]", fmt.Sprintf(format, value))
	}
	a.Equal("[redacted]", slog.AnyValue(value).Resolve().String())
	raw, err := json.Marshal(value)
	a.NoError(err)
	a.JSONEq(`"[redacted]"`, string(raw))
}

func TestAccess(t *testing.T) {
	a := require.New(t)
	acc, text := testAccess(t)
	again, err := generateAccessKey()
	a.NoError(err)
	a.NotEqual(text, again)
	a.Len(text, 57)
	a.True(strings.HasPrefix(text, "psk2-"))
	body := text[5:]
	a.Equal(strings.ToLower(body), body)
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(body))
	a.NoError(err)
	a.Len(raw, 32)
	a.NotEqual(make([]byte, 32), raw)
	a.Equal(raw, acc.state.key[:])
	checkRedacted(t, acc)
	checkRedacted(t, acc.state)
	// A final character carries only one bit. The 15 alternatives with
	// the same high bit decode to the same bytes in permissive parsers.
	invalid := []string{
		"", "password", "psk1-" + body, "PSK2-" + body, "psk2-" + strings.ToUpper(body),
		text + "=", text[:56], text + "a", " " + text, text + " ", text + "\n", text + "\r\n",
		"psk2-" + body[:20] + "\n" + body[21:], "psk2-" + body[:20] + "\r" + body[21:],
		"psk2-" + body[:2] + "-" + body[3:], "psk2-" + strings.Repeat("a", 52),
		"psk2-" + hex.EncodeToString(raw), strings.Repeat("a", 1<<16),
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	end := strings.IndexByte(alphabet, text[56])
	a.Contains([]int{0, 16}, end)
	for i := 1; i < 16; i++ {
		invalid = append(invalid, text[:56]+string(alphabet[end+i]))
	}
	for _, bad := range invalid {
		got, err := privateAccess(bad)
		a.ErrorIs(err, errAccess)
		a.Zero(got)
		a.NotContains(err.Error(), body)
	}
	alias := acc
	alias.discard()
	a.Zero(acc.state.key)
	for _, policy := range []accessPolicy{
		{}, acc, {state: &accessState{mode: privateMode}},
		{state: &accessState{mode: publicMode, key: [32]byte{1}}},
		{state: &accessState{mode: 3}},
	} {
		p, c, err := begin(policy)
		a.ErrorIs(err, errAccess)
		a.Nil(c)
		a.Zero(p)
	}
}

func FuzzAccess(f *testing.F) {
	f.Add("")
	f.Add("psk2-" + accessEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	f.Add("psk2-" + strings.Repeat("a", 52))
	f.Add("psk1-" + strings.Repeat("q", 52))
	f.Fuzz(func(t *testing.T, text string) {
		p, err := privateAccess(text)
		if err != nil {
			if p.state != nil {
				t.Fatal("failed parse returned an access handle")
			}
			return
		}
		defer p.discard()
		if p.state.mode != 2 || p.state.key == ([32]byte{}) ||
			"psk2-"+accessEncoding.EncodeToString(p.state.key[:]) != text {
			t.Fatal("noncanonical access")
		}
	})
}
