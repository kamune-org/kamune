package fingerprint

import (
	"crypto/sha512"
	hexenc "encoding/hex"
	"encoding/json/v2"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEnglishV1Table(t *testing.T) {
	a := require.New(t)
	table := strings.ReplaceAll(englishV1Table, "\r\n", "\n")
	rows := strings.Split(strings.TrimSuffix(table, "\n"), "\n")
	a.Len(rows, 256)
	word := regexp.MustCompile("^[a-z]+$")
	type position struct {
		row, column int
	}
	seen := make(map[string]position, 256*6)
	for i, row := range rows {
		words := strings.Split(row, " ")
		a.Len(words, 6, "row %d", i)
		for j, w := range words {
			a.Regexp(word, w)
			first, duplicate := seen[w]
			a.False(duplicate,
				"%q at row %d column %d repeats row %d column %d",
				w, i, j+1, first.row, first.column)
			seen[w] = position{i, j + 1}
		}
	}
	a.Len(seen, 256*6)

	// Pin the complete RFC007 mapping, including rows outside the fixtures.
	a.Equal("bf934d0b1ceeb71a803274864520901ceca31e10278d8e6946d525d069ed810d",
		fmt.Sprintf("%x", sha512.Sum512_256([]byte(table))))
}

func englishV1Decoder(t *testing.T) func(string) [32]byte {
	t.Helper()
	a := require.New(t)
	var inverse [8]map[string]byte
	for pos := range inverse {
		inverse[pos] = make(map[string]byte)
	}
	for i, row := range strings.Split(strings.TrimSpace(englishV1Table), "\n") {
		words := strings.Fields(row)
		a.Len(words, 6)
		for j, pos := range []int{1, 2, 3, 4, 6, 7} {
			inverse[pos][words[j]] = byte(i)
		}
		number := strconv.Itoa(i + 2)
		inverse[0][number] = byte(i)
		inverse[5][number] = byte(i)
	}

	return func(text string) [32]byte {
		t.Helper()
		var decoded [32]byte
		lines := strings.Split(text, "\n")
		a.Len(lines, 4)
		for i, line := range lines {
			body, ok := strings.CutSuffix(line, ".")
			a.True(ok)
			tokens := strings.Split(body, " ")
			a.Len(tokens, 8)
			for pos, token := range tokens {
				value, found := inverse[pos][token]
				a.True(found, "unexpected token %q in position %d", token, pos)
				decoded[8*i+pos] = value
			}
		}
		return decoded
	}
}

func TestEnglishV1RoundTrip(t *testing.T) {
	a := require.New(t)
	decode := englishV1Decoder(t)
	// Rotate the starting value to cover every byte at every position.
	for start := range 256 {
		var digest [32]byte
		for i := range digest {
			digest[i] = byte(start + i)
		}
		a.Equal(digest, decode(EnglishV1(digest)))
	}
}

func TestEnglishV1Vectors(t *testing.T) {
	a := require.New(t)
	decode := englishV1Decoder(t)
	data, err := os.ReadFile("../../docs/rfc/testdata/v3/english.json")
	a.NoError(err)
	var corpus struct {
		Format string `json:"format"`
		Cases  []struct {
			ID    string `json:"id"`
			Input struct {
				Digest string `json:"digest_hex"`
			} `json:"input"`
			Expected struct {
				Text string `json:"text"`
			} `json:"expected"`
		} `json:"cases"`
	}
	a.NoError(json.Unmarshal(data, &corpus, json.RejectUnknownMembers(true)))
	a.Equal("kamune-vectors/1", corpus.Format)
	// Peer and deployment use the two fingerprint digests in RFC006 §6.2.
	inputs := map[string]string{
		"english.peer":       "937a10168c9c0db81536e4fbcbc10fe79870ff0706c87f09409bee9aff52538c",
		"english.deployment": "7f7471194493dce3cdd9c2d119e1ed7d02da71b1d32bef0bdb06e6acbeae9022",
		"english.example":    "0a00000000050000290101010111010154020202021e020216030303030d0303",
		"english.bounds":     "0000000000000000ffffffffffffffff00ff00ff00ff00ffff00ff00ff00ff00",
		"english.distinct":   "0cd4c5e3de0cd4ba01d800e30201db0000ce00000000ce0002630101e803e8e8",
	}
	for _, tc := range corpus.Cases {
		a.Contains(inputs, tc.ID)
		a.Equal(inputs[tc.ID], tc.Input.Digest)
		delete(inputs, tc.ID)
		raw, err := hexenc.DecodeString(tc.Input.Digest)
		a.NoError(err)
		a.Len(raw, 32)
		a.Equal([32]byte(raw), decode(tc.Expected.Text), tc.ID)
		a.Equal(tc.Expected.Text, EnglishV1([32]byte(raw)), tc.ID)
	}
	a.Empty(inputs)
}
