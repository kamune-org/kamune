package servicepin

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kamune-org/kamune/internal/serviceaddr"
	"github.com/kamune-org/kamune/pkg/attest"
)

// Read the approved identity bytes independently of the local codec.
func recorded(t testing.TB) []byte {
	t.Helper()
	a := require.New(t)
	data, err := os.ReadFile("../../docs/rfc/testdata/v3/components.json")
	a.NoError(err)
	var doc struct {
		Format string `json:"format"`
		Cases  []struct {
			ID       string `json:"id"`
			Expected struct {
				Identity string `json:"identity_hex"`
			} `json:"expected"`
		} `json:"cases"`
	}
	a.NoError(json.Unmarshal(data, &doc))
	a.Equal("kamune-vectors/1", doc.Format)
	for _, item := range doc.Cases {
		if item.ID == "core.identity" {
			id, err := hex.DecodeString(item.Expected.Identity)
			a.NoError(err)
			a.Len(id, 1986)
			return id
		}
	}
	t.Fatal("missing core.identity")
	return nil
}

func TestPinImage(t *testing.T) {
	a := require.New(t)
	zero := []byte{1, 0, 0, 0, 0}
	raw, err := New().Encode()
	a.NoError(err)
	a.Equal(zero, raw)
	b, err := Decode(zero)
	a.NoError(err)
	a.Equal(New(), b)
	id := recorded(t)
	ref := Installation{1, 2, 3, 4, 15: 5}
	// Key text, independent of length. A larger key comes first.
	longer, shorter := "tcp://longer:1", "udp://b:2"
	expected := []byte{1, 0, 1, 0, 2}
	expected = append(expected, ref[:]...)
	expected = append(expected, 1, 2, 3, 4, 5, 6, 7, 8)
	expected = append(expected, id...)
	for _, text := range []string{longer, shorter} {
		expected = append(expected, 0, byte(len(text)))
		expected = append(expected, text...)
		expected = append(expected, ref[:]...)
	}
	copyRaw := bytes.Clone(expected)
	book, err := Decode(copyRaw)
	a.NoError(err)
	clear(copyRaw)
	pin, err := attest.ParsePublicIdentity(id)
	a.NoError(err)
	for _, text := range []string{shorter, longer} {
		view := read(t, book, ref, endpoint(t, text))
		a.Equal(pin, view.Identity())
		a.True(view.Associated())
		a.EqualValues(0x0102030405060708, view.Number())
	}
	for range 12 {
		encoded, err := book.Encode()
		a.NoError(err)
		a.Equal(expected, encoded)
		clear(encoded)
	}
	for i := range expected {
		_, err = Decode(expected[:i])
		a.ErrorIs(err, ErrTable)
	}
}

func TestInvalidImages(t *testing.T) {
	a := require.New(t)
	deny := func(data []byte) {
		t.Helper()
		got, err := Decode(data)
		a.ErrorIs(err, ErrTable)
		a.Zero(got)
	}
	for _, data := range [][]byte{
		{}, {0, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 0}, {1, 0, 1, 0, 1},
		make([]byte, MaxSize+1),
	} {
		deny(data)
	}
	b := New()
	ref1, ref2 := Installation{1}, Installation{2}
	first, second := endpoint(t, "udp://a:1"), endpoint(t, "udp://b:1")
	b, _ = update(t, b, read(t, b, ref2, second), Enroll, identity(t, 1, 2))
	b, _ = update(t, b, read(t, b, ref1, first), Enroll, identity(t, 3, 4))
	raw, err := b.Encode()
	a.NoError(err)
	const rows = 5
	const other = rows + 2010
	const bindings = other + 2010
	const length = 9
	const last = bindings + 2 + length + 16
	a.Equal(ref1[:], raw[rows:rows+16])
	a.Equal(ref2[:], raw[other:other+16])
	a.Equal(first.String(), string(raw[bindings+2:bindings+2+length]))
	a.Equal(second.String(), string(raw[last+2:last+2+length]))
	for _, change := range []func([]byte){
		func(p []byte) { p[0]++ },
		func(p []byte) { p[2] = 0 },
		func(p []byte) { p[2] = InstallationLimit + 1 },
		func(p []byte) { p[4] = 1 },
		func(p []byte) { p[4] = EndpointLimit + 1 },
		func(p []byte) { clear(p[rows : rows+16]) },
		func(p []byte) { clear(p[other+16 : other+24]) },
		func(p []byte) { p[rows+24]++ },
		func(p []byte) { p[other+25]++ },
		func(p []byte) { clear(p[other+26 : other+58]) },
		func(p []byte) { copy(p[other+24:bindings], p[rows+24:other]) },
		func(p []byte) { p[other] = 1 },
		func(p []byte) { p[rows] = 3 },
		func(p []byte) { p[last+1] = 0 },
		func(p []byte) { p[bindings] = 255 },
		func(p []byte) { p[last+1]++ },
		func(p []byte) { copy(p[last+2:], first.String()) },
		func(p []byte) { copy(p[bindings+2:], "udp://z:1") },
		func(p []byte) { copy(p[bindings+2:], "UDP://a:1") },
		func(p []byte) { copy(p[bindings+2:], "udp://A:1") },
		func(p []byte) { clear(p[len(p)-16:]) },
		func(p []byte) { p[len(p)-16] = 1 },
		func(p []byte) { p[len(p)-16] = 3 },
		func(p []byte) { binary.BigEndian.PutUint16(p[bindings:], uint16(len(p)-bindings-18)) },
	} {
		damaged := bytes.Clone(raw)
		change(damaged)
		deny(damaged)
	}
	deny(append(bytes.Clone(raw), 0))
	// The same endpoint with a query can never be a stored key.
	alias := first.String() + "?dp=d1-" + strings.Repeat("a", 52)
	bad := append(bytes.Clone(raw[:bindings]), 0, byte(len(alias)))
	bad = append(bad, alias...)
	deny(append(bad, raw[bindings+2+length:]...))
	for _, invalid := range []Book{
		{},
		{pins: b.pins, keys: map[serviceaddr.Key]Installation{}},
		{pins: b.pins, keys: map[serviceaddr.Key]Installation{first: ref1, second: ref1}},
		{pins: b.pins, keys: map[serviceaddr.Key]Installation{first: ref1, {}: ref2}},
		{pins: map[Installation]pin{ref1: b.pins[ref1], ref2: {}}, keys: b.keys},
	} {
		out, err := invalid.Encode()
		a.ErrorIs(err, ErrTable)
		a.Nil(out)
	}
}

func fullBook(t testing.TB) Book {
	t.Helper()
	b := New()
	for i := range EndpointLimit {
		ref := Installation{byte(1 + i%InstallationLimit)}
		prefix := fmt.Sprintf("wss://d%d:443/", i+1)
		key := endpoint(t, prefix+strings.Repeat("x", serviceaddr.MaxAddress-len(prefix)))
		snap := read(t, b, ref, key)
		if i < InstallationLimit {
			b, _ = update(t, b, snap, Enroll, identity(t, ref[0], ref[0]+32))
		} else {
			b, _ = update(t, b, snap, Use, snap.Identity())
		}
	}
	return b
}

func TestPinTableCapacity(t *testing.T) {
	a := require.New(t)
	full := fullBook(t)
	raw, err := full.Encode()
	a.NoError(err)
	a.Len(raw, 163813)
	a.Equal(163813, MaxSize)
	reopened, err := Decode(raw)
	a.NoError(err)
	a.Equal(full, reopened)
	extra := endpoint(t, "ws://extra:1")
	candidate := identity(t, 99, 100)
	s := read(t, full, Installation{99}, extra)
	_, _, err = full.Apply(s, Enroll, candidate)
	a.ErrorIs(err, ErrCapacity)
	pending := read(t, full, Installation{1}, extra)
	for _, op := range []Action{Use, Replace} {
		id := candidate
		if op == Use {
			id = pending.Identity()
		}
		_, _, err := full.Apply(pending, op, id)
		a.ErrorIs(err, ErrCapacity)
		current, err := full.Encode()
		a.NoError(err)
		a.Equal(raw, current)
	}
	for key, ref := range full.keys {
		current := read(t, full, ref, key)
		update(t, full, current, Use, current.Identity())
		replaced, _ := update(t, full, current, Replace, candidate)
		a.Len(replaced.keys, EndpointLimit)
		a.Len(replaced.pins, InstallationLimit)
		break
	}
}

func FuzzDeploymentTable(f *testing.F) {
	b := New()
	ref := Installation{1}
	b, _ = update(f, b, read(f, b, ref, endpoint(f, "wss://a:443")), Enroll, identity(f, 1, 2))
	b, _ = update(f, b, read(f, b, ref, endpoint(f, "udp://b:3")), Use, identity(f, 1, 2))
	raw, err := b.Encode()
	require.New(f).NoError(err)
	f.Add(raw)
	f.Add([]byte{1, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := Decode(data)
		a := require.New(t)
		if err != nil {
			a.ErrorIs(err, ErrTable)
			a.Zero(b)
			return
		}
		reencoded, err := b.Encode()
		a.NoError(err)
		a.Equal(data, reencoded)
	})
}

func BenchmarkPinTable(b *testing.B) {
	full := fullBook(b)
	raw, err := full.Encode()
	require.New(b).NoError(err)
	b.Run("encode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := full.Encode(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("decode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := Decode(raw); err != nil {
				b.Fatal(err)
			}
		}
	})
}
