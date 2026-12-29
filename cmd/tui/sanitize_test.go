package main

import (
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestSanitizeText(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"plain", "hello", "hello"},
		{"persian with zwnj", "علی\u200Cرضا", "علی\u200Cرضا"},
		{"emoji with zwj", "👩\u200D💻", "👩\u200D💻"},
		{"bidi marks kept", "a\u200Fb\u200Ec", "a\u200Fb\u200Ec"},
		{"osc 52", "a\x1b]52;c;aGk=\x07b", "ab"},
		{"osc 0 with st", "a\x1b]0;title\x1b\\b", "ab"},
		{"unterminated osc", "a\x1b]0;title", "a"},
		{"sgr", "\x1b[31mred\x1b[0m", "red"},
		{"esc sequence", "a\x1bcb", "ab"},
		{"trailing esc", "a\x1b", "a"},
		{"c1 csi", "a\u009b31mb", "a31mb"},
		{"c0 and del", "a\x00\x07\x08\x7fb", "ab"},
		{"bidi override", "a\u202Eb\u202Cc", "abc"},
		{"bidi isolate", "a\u2066b\u2069c", "abc"},
		{"arabic letter mark kept", "a\u061Cb", "a\u061Cb"},
		{"zero-width space", "a\u200Bb", "ab"},
		{"word joiner and invisible times", "a\u2060b\u2062c", "abc"},
		{"byte order mark", "\uFEFFab", "ab"},
		{"deprecated format", "a\u206Ab\u206Fc", "abc"},
		{"tag characters", "a\U000E0001\U000E0041b", "ab"},
		{"soft hyphen", "a\u00ADb", "ab"},
		{"crlf", "a\r\nb", "a\nb"},
		{"cr", "a\rb", "a\nb"},
		{"line separator", "a\u2028b\u2029c", "a\nb\nc"},
		{"tab", "a\tb", "a    b"},
		{"invalid utf-8", "a\xffb", "ab"},
		{"truncated rune", "a\xe2\x1b[31mb", "a\uFFFD[31mb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := require.New(t)
			got := sanitizeText(tt.input)
			a.Equal(tt.want, got)
			a.True(utf8.ValidString(got))
		})
	}
}

func TestSanitizeLine(t *testing.T) {
	a := require.New(t)
	a.Equal("a b c", sanitizeLine("a\nb\r\nc"))
}
