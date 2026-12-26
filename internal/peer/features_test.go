package peer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	fileExample     = "kamune.file-transfer"
	announcementHex = "01146b616d756e652e66696c652d7472616e736665720200010003"
)

func rawOffer(id string, versions ...uint16) []byte {
	raw := append([]byte{byte(len(id))}, id...)
	raw = append(raw, byte(len(versions)))
	for _, v := range versions {
		raw = binary.BigEndian.AppendUint16(raw, v)
	}
	return raw
}

func rawExtension(id string, version, kind uint16) []byte {
	raw := append([]byte{byte(len(id))}, id...)
	return append(raw, byte(version>>8), byte(version), byte(kind>>8), byte(kind))
}

func TestCapabilityExample(t *testing.T) {
	a := require.New(t)
	want := advertisement{{fileExample, []uint16{1, 3}}}
	fixed := fromHex(t, announcementHex)
	a.Len(fixed, 27)
	raw, err := want.encode()
	a.NoError(err)
	a.Equal(fixed, raw)
	decoded, err := parseAdvertisement(fixed)
	a.NoError(err)
	clear(fixed)
	a.Equal(want, decoded)
	for i := range len(raw) {
		got, err := parseAdvertisement(raw[:i])
		a.ErrorIs(err, ErrCapabilities)
		a.Nil(got)
	}
	_, err = parseAdvertisement(append(raw, 0))
	a.ErrorIs(err, ErrCapabilities)
	var absent advertisement
	_, err = absent.encode()
	a.ErrorIs(err, ErrCapabilities)
	empty, err := parseAdvertisement([]byte{0})
	a.NoError(err)
	a.NotNil(empty)
	a.Empty(empty)
	raw, err = empty.encode()
	a.NoError(err)
	a.Equal([]byte{0}, raw)
}

func TestExtensionEnvelopeBytes(t *testing.T) {
	a := require.New(t)
	e := extension{id: "org.example.test", version: 3, kind: 65535, payload: []byte{1, 0, 2}}
	fixed := fromHex(t, "106f72672e6578616d706c652e746573740003ffff010002")
	raw, err := e.encode()
	a.NoError(err)
	a.Equal(fixed, raw)
	got, err := parseExtension(fixed)
	a.NoError(err)
	a.Equal(e, got)
	for i := range len(raw) - len(e.payload) {
		_, err := parseExtension(raw[:i])
		a.ErrorIs(err, ErrExtension)
	}
	for _, v := range []uint16{1, 65535} {
		e.version = v
		e.payload = nil
		raw, err := e.encode()
		a.NoError(err)
		a.Equal(rawExtension(e.id, v, 65535), raw)
		d, err := parseExtension(raw)
		a.NoError(err)
		a.Equal(e.id, d.id)
		a.Equal(v, d.version)
		a.Empty(d.payload)
	}
	for _, pair := range [][2]uint16{{0, 1}, {1, 0}, {0, 0}} {
		e.version, e.kind = pair[0], pair[1]
		_, err = e.encode()
		a.ErrorIs(err, ErrExtension)
		_, err = parseExtension(rawExtension(e.id, e.version, e.kind))
		a.ErrorIs(err, ErrExtension)
	}
	e.version, e.kind = 1, 1
	e.payload = make([]byte, maxPlaintext-5-len(e.id)+1)
	_, err = e.encode()
	a.ErrorIs(err, ErrTooLarge)
	_, err = parseExtension(make([]byte, maxPlaintext+1))
	a.ErrorIs(err, ErrExtension)
}

func TestSharedFeatureIdentifiers(t *testing.T) {
	a := require.New(t)
	maxID := "a." + strings.Repeat("b", 62)
	for _, id := range []string{"0.0", "a.b", fileExample, "com.example.whiteboard",
		"kamune.unknown", "1.a--a.b-9", "a.z-1.0", maxID} {
		list, err := parseAdvertisement(append([]byte{1}, rawOffer(id, 1)...))
		a.NoError(err, id)
		a.Equal(id, list[0].id)
		op, err := parseExtension(rawExtension(id, 1, 1))
		a.NoError(err, id)
		a.Equal(id, op.id)
	}
	for _, id := range []string{"", "a", "a.b.", "a..b", "a.-b", "a.b-", "-.a", "a.-.b",
		"b-.x", "A.b", "a.B", " x.y", "a.b ", "a.b\r", "a.é", "a.\x00", "a.b_", "a.\xff",
		".a.b", "../x", "org", "a/b", "a.b+c", maxID + "c"} {
		a.False(validIdentifier(id), id)
		list, err := parseAdvertisement(append([]byte{1}, rawOffer(id, 1)...))
		a.ErrorIs(err, ErrCapabilities, id)
		a.Nil(list)
		_, err = advertisement{{id, []uint16{1}}}.encode()
		a.ErrorIs(err, ErrCapabilities, id)
		_, err = parseExtension(rawExtension(id, 1, 1))
		a.ErrorIs(err, ErrExtension, id)
		_, err = extension{id: id, version: 1, kind: 1}.encode()
		a.ErrorIs(err, ErrExtension, id)
	}
}

func maximumAdvertisement() advertisement {
	all := make(advertisement, 64)
	for i := range all {
		all[i].id = fmt.Sprintf("%02d.%s", i, strings.Repeat("z", 61))
		for j := range 16 {
			all[i].versions = append(all[i].versions, uint16(j+1))
		}
	}
	return all
}

func TestAdvertisementBounds(t *testing.T) {
	a := require.New(t)
	all := maximumAdvertisement()
	raw, err := all.encode()
	a.NoError(err)
	a.Len(raw, 6273)
	got, err := parseAdvertisement(raw)
	a.NoError(err)
	a.Equal(all, got)
	bad := all.clone()
	bad[0].versions = append(bad[0].versions, 65535)
	for _, list := range []advertisement{
		bad, append(all, offer{"zz.z", []uint16{1}}),
		{{"a.b", nil}}, {{"a.b", []uint16{0}}},
		{{"a.b", []uint16{1, 1}}}, {{"a.b", []uint16{4, 3}}},
		{{"a.b", []uint16{1}}, {"a.b", []uint16{2}}},
		{{"b.c", []uint16{1}}, {"a.b", []uint16{2}}},
	} {
		wire, err := list.encode()
		a.ErrorIs(err, ErrCapabilities)
		a.Nil(wire)
		wire = []byte{byte(len(list))}
		for _, entry := range list {
			wire = append(wire, rawOffer(entry.id, entry.versions...)...)
		}
		parsed, err := parseAdvertisement(wire)
		a.ErrorIs(err, ErrCapabilities)
		a.Nil(parsed)
	}
	for _, n := range []int{8192, 8193} {
		// No legal list reaches the payload ceiling. Never retain the
		// well-formed prefix even at the ceiling.
		got, err := parseAdvertisement(append(raw, make([]byte, n-len(raw))...))
		a.ErrorIs(err, ErrCapabilities)
		a.Nil(got)
	}
	for _, b := range [][]byte{{65}, {1, 255}, {1, 3, 'a', '.', 'b', 255, 0, 1}, {1, 0, 1, 0, 1}} {
		got, err := parseAdvertisement(b)
		a.ErrorIs(err, ErrCapabilities)
		a.Nil(got)
	}
}

func TestVersionExamples(t *testing.T) {
	a := require.New(t)
	for _, tc := range []struct {
		left, right []uint16
		want        uint16
	}{
		{[]uint16{1, 2, 3}, []uint16{1, 2}, 2},
		{[]uint16{1, 3}, []uint16{1, 2}, 1},
		{[]uint16{1, 3}, []uint16{2}, 0},
		{[]uint16{1}, nil, 0},
		{[]uint16{1, 9, 65535}, []uint16{2, 65535}, 65535},
	} {
		left := advertisement{{fileExample, tc.left}}
		right := advertisement{}
		if tc.right != nil {
			right = append(right, offer{fileExample, tc.right})
		}
		for range 2 {
			got := selectVersions(left, right)
			a.Equal(tc.want, got[fileExample])
			a.Equal(tc.want == 0, len(got) == 0)
			left, right = right, left
		}
	}
}

func FuzzAdvertisement(f *testing.F) {
	f.Add(fromHex(f, announcementHex))
	f.Add([]byte{0})
	f.Add(append([]byte{1}, rawOffer("a.b", 1, 65535)...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		list, err := parseAdvertisement(raw)
		if err != nil {
			return
		}
		a := require.New(t)
		out, err := list.encode()
		a.NoError(err)
		a.Equal(raw, out)
		a.LessOrEqual(len(out), 6273)
	})
}

func FuzzExtension(f *testing.F) {
	f.Add(rawExtension("org.example.ping", 1, 1))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		e, err := parseExtension(raw)
		if err != nil {
			return
		}
		a := require.New(t)
		out, err := e.encode()
		a.NoError(err)
		a.True(bytes.Equal(raw, out))
	})
}
