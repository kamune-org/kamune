package broker

import (
	"bytes"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestV3MatchedComponents(t *testing.T) {
	a := require.New(t)
	raw, err := os.ReadFile(v3VectorDir + "components.json")
	a.NoError(err)
	var cases v3Vectors[struct {
		ID       string         `json:"id"`
		Input    jsontext.Value `json:"input"`
		Expected jsontext.Value `json:"expected"`
	}]
	a.NoError(json.Unmarshal(raw, &cases))
	a.Equal(v3VectorFormat, cases.Format)
	var sides [2]v3Operation
	for _, v := range cases.Cases {
		if v.ID != "broker.listener" && v.ID != "broker.dialer" {
			continue
		}
		var in, expected map[string]string
		a.NoError(json.Unmarshal(v.Input, &in))
		a.NoError(json.Unmarshal(v.Expected, &expected))
		field := func(k string, size int) []byte {
			t.Helper()
			b := hexV3(t, in[k+"_hex"])
			a.Len(b, size)
			return b
		}
		num := func(k string) uint64 {
			n, err := strconv.ParseUint(in[k], 10, 64)
			a.NoError(err)
			return n
		}
		op := v3Operation{
			kind: v3Matched, v3Tuple: v3Tuple{num("create"), num("number"), num("operation")},
			ref: v3Ref{value: [16]byte(field("ref", 16))}, match: v3Match{value: [16]byte(field("match", 16))}, role: field("role", 1)[0],
			self: readAddressV3(field("self", 6)), peer: readAddressV3(field("peer", 6)),
			instance: v3Instance{value: [16]byte(field("instance", 16))}, expiry: num("effective_expiry_s"),
		}
		want := hexV3(t, expected["matched_hex"])
		a.Len(want, 94)
		wire, err := op.encode(v3S2C, v3Once)
		a.NoError(err)
		a.Equal(want, wire)
		got, err := decodeOperationV3(want, v3S2C, v3Once)
		a.NoError(err)
		a.Equal(op, got)
		if v.ID == "broker.listener" {
			a.EqualValues(v3Listen, got.role)
		} else {
			a.EqualValues(v3Dial, got.role)
		}
		sides[got.role-1] = got
	}
	l, d := sides[0], sides[1]
	a.NotZero(l)
	a.NotZero(d)
	a.Equal(l.self, d.peer)
	a.Equal(l.peer, d.self)
	a.NotEqual(l.ref, d.ref)
	a.Equal(l.instance, d.instance)
	a.Equal(l.match, d.match)
	a.Equal(l.expiry, d.expiry)
}

type operationV3 struct {
	name     string
	op       v3Operation
	dir, use byte
	length   int
}

func examplesV3() []operationV3 {
	ref, instance, match := v3Ref{value: [16]byte{1}}, v3Instance{value: [16]byte{2}}, v3Match{value: [16]byte{3}}
	rid := v3RID{value: [32]byte{4}}
	one, two, three := v3Tuple{1, 1, 1}, v3Tuple{1, 2, 2}, v3Tuple{1, 3, 3}
	listen := v3Operation{kind: v3Register, v3Tuple: one, rid: rid, role: v3Listen, use: v3Once, created: 1800000000, expiry: 1800000600}
	dial := listen
	dial.role, dial.instance = v3Dial, instance
	reuse := v3Operation{kind: v3Register, v3Tuple: one, rid: rid, role: v3Listen, use: v3Reuse}
	registered := v3Operation{kind: v3Registered, v3Tuple: one, ref: ref, self: clientAddrV3, lease: 60}
	issue := registered
	issue.instance, issue.expiry = instance, dial.expiry
	matched := v3Operation{kind: v3Matched, v3Tuple: one, ref: ref, match: match, role: v3Listen, self: clientAddrV3, peer: otherAddrV3}
	redeem := matched
	redeem.instance, redeem.expiry = instance, dial.expiry
	return []operationV3{
		{"listen", listen, 1, 1, 75},
		{"dial", dial, 1, 1, 91},
		{"reusable", reuse, 1, 2, 59},
		{"registered", registered, 2, 2, 51},
		{"issue", issue, 2, 1, 75},
		{"refresh", v3Operation{kind: v3Refresh, v3Tuple: two, ref: ref}, 1, 2, 41},
		{"withdraw", v3Operation{kind: v3Withdraw, v3Tuple: three, ref: ref}, 1, 2, 41},
		{"matched", matched, 2, 2, 70},
		{"redeem", redeem, 2, 1, 94},
		{"ack", v3Operation{kind: v3Ack, v3Tuple: one, ref: ref, match: match}, 1, 2, 57},
		{"refused", v3Operation{kind: v3Refused, v3Tuple: one, reason: v3Unknown}, 2, 2, 26},
		{"withdrawn", v3Operation{kind: v3Withdrawn, v3Tuple: three, ref: ref}, 2, 2, 41},
	}
}

func TestV3OperationLengths(t *testing.T) {
	for _, tc := range examplesV3() {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			raw, err := tc.op.encode(tc.dir, tc.use)
			a.NoError(err)
			a.Len(raw, tc.length)
			got, err := decodeOperationV3(raw, tc.dir, tc.use)
			a.NoError(err)
			a.Equal(tc.op, got)
			a.Equal("[redacted]", fmt.Sprintf("%#v", got))
			b, err := json.Marshal(got)
			a.NoError(err)
			a.Equal(`"[redacted]"`, string(b))
			reject := func(b []byte, dir, use byte) {
				t.Helper()
				got, err := decodeOperationV3(b, dir, use)
				a.ErrorIs(err, errV3Operation)
				a.Zero(got)
			}
			for n := range len(raw) {
				reject(raw[:n], tc.dir, tc.use)
			}
			reject(append(bytes.Clone(raw), 0), tc.dir, tc.use)
			reject(raw, 3-tc.dir, tc.use)
			for _, idx := range []int{1, 9, 17} {
				z := bytes.Clone(raw)
				clear(z[idx : idx+8])
				reject(z, tc.dir, tc.use)
			}
			if tc.op.kind == v3Matched || tc.op.kind == v3Registered || tc.op.kind == v3Register {
				reject(raw, tc.dir, 3-tc.use)
			}
			if tc.op.kind == v3Matched || tc.op.kind == v3Registered {
				reject(raw, tc.dir, 0)
			}
			unused := tc.op
			if unused.kind == v3Register {
				unused.reason = 1
			} else {
				unused.rid.value[0] = 1
			}
			encoded, err := unused.encode(tc.dir, tc.use)
			a.ErrorIs(err, errV3Operation)
			a.Nil(encoded)
		})
	}
}

func TestV3OperationRejections(t *testing.T) {
	a := require.New(t)
	ops := examplesV3()
	for _, tc := range []struct{ index, off, n int }{
		{0, 25, 32}, {0, 57, 1}, {0, 58, 1}, {0, 59, 8}, {0, 67, 8}, {1, 75, 16},
		{3, 25, 16}, {3, 45, 2}, {3, 47, 4}, {4, 51, 16}, {4, 67, 8}, {5, 25, 16},
		{6, 25, 16}, {7, 25, 16}, {7, 41, 16}, {7, 57, 1}, {7, 62, 2}, {7, 68, 2},
		{8, 70, 16}, {8, 86, 8}, {9, 25, 16}, {9, 41, 16}, {10, 25, 1}, {11, 25, 16},
	} {
		ex := ops[tc.index]
		raw, err := ex.op.encode(ex.dir, ex.use)
		a.NoError(err)
		clear(raw[tc.off : tc.off+tc.n])
		_, err = decodeOperationV3(raw, ex.dir, ex.use)
		a.ErrorIs(err, errV3Operation, "%s offset %d", ex.name, tc.off)
	}
	for _, tc := range ops {
		switch tc.op.kind {
		case v3Register, v3Matched, v3Ack:
			tc.op.number = 2
		case v3Refresh, v3Withdraw, v3Withdrawn:
			tc.op.number = 1
		default:
			continue
		}
		_, err := tc.op.encode(tc.dir, tc.use)
		a.ErrorIs(err, errV3Operation)
	}
	for _, expiry := range []uint64{1800000000, 1800086400, 1800086401, math.MaxUint64} {
		op := ops[0].op
		op.expiry = expiry
		_, err := op.encode(1, 1)
		if expiry == 1800086400 {
			a.NoError(err)
		} else {
			a.ErrorIs(err, errV3Operation)
		}
	}
	op := ops[7].op
	for _, peer := range []netip.AddrPort{clientAddrV3, {}, netip.MustParseAddrPort("[::1]:3")} {
		op.peer = peer
		_, err := op.encode(2, 2)
		a.ErrorIs(err, errV3Operation)
	}
	op = ops[10].op
	for n := range 256 {
		op.reason = byte(n)
		raw, err := op.encode(2, 2)
		if n >= 1 && n <= 8 {
			a.NoError(err)
			a.Equal(byte(n), raw[25])
		} else {
			a.ErrorIs(err, errV3Operation)
		}
	}
}

func FuzzV3Operation(f *testing.F) {
	for _, tc := range examplesV3() {
		raw, err := tc.op.encode(tc.dir, tc.use)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw, tc.dir, tc.use)
	}
	f.Add([]byte{}, byte(1), byte(0))
	f.Fuzz(func(t *testing.T, raw []byte, dir, use byte) {
		o, err := decodeOperationV3(raw, dir, use)
		if err != nil {
			if o != (v3Operation{}) {
				t.Fatal("partial operation")
			}
			return
		}
		if len(raw) < 26 || len(raw) > 94 || raw[0] != o.kind ||
			binary.BigEndian.Uint64(raw[1:]) != o.create || o.create == 0 ||
			o.number == 0 || o.operation == 0 {
			t.Fatal("invalid operation prefix")
		}
		got, err := o.encode(dir, use)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatal("noncanonical operation")
		}
	})
}

func TestV3Association(t *testing.T) {
	a := require.New(t)
	cases := examplesV3()
	id := v3ID{1}
	reg, issue, matched := cases[0].op, cases[4].op, cases[8].op
	policy, err := (v3AddressConfig{}).bind(serverAddrV3, nil)
	a.NoError(err)
	assoc := v3Association{addresses: policy, self: clientAddrV3, register: reg, current: reg, channel: id}
	check := func(o v3Operation, want error) {
		t.Helper()
		dir := byte(v3S2C)
		if o.kind == v3Ack {
			dir = v3C2S
		}
		raw, err := o.encode(dir, assoc.register.use)
		a.NoError(err)
		before := assoc
		got, err := assoc.check(id, raw, dir)
		a.ErrorIs(err, want)
		if want != nil {
			a.Zero(got)
		} else {
			a.Equal(o, got)
		}
		a.Equal(before, assoc)
	}
	issue.expiry--
	matched.expiry--
	check(matched, nil)
	check(issue, nil)
	a.Zero(assoc.ref)
	a.Zero(assoc.instance)
	a.Zero(assoc.expiry)
	dup := matched
	dup.expiry = reg.created
	check(dup, errV3Association)
	dup.expiry = reg.expiry + 1
	check(dup, errV3Association)
	// Once a creation result is known, every carried field must match it.
	assoc.ref, assoc.instance, assoc.expiry = issue.ref, issue.instance, issue.expiry
	raw, err := matched.encode(2, 1)
	a.NoError(err)
	_, err = assoc.check(v3ID{2}, raw, 2)
	a.ErrorIs(err, errV3Association)
	for _, change := range []func(*v3Operation){
		func(o *v3Operation) { o.create++ },
		func(o *v3Operation) { o.operation++ },
		func(o *v3Operation) { o.self, o.peer = o.peer, o.self },
		func(o *v3Operation) { o.role = v3Dial },
		func(o *v3Operation) { o.ref.value[0]++ },
		func(o *v3Operation) { o.instance.value[0]++ },
		func(o *v3Operation) { o.expiry-- },
	} {
		bad := matched
		change(&bad)
		check(bad, errV3Association)
	}
	assoc.current = cases[5].op
	check(matched, nil)
	check(issue, errV3Association)
	refresh := issue
	refresh.v3Tuple = assoc.current.v3Tuple
	check(refresh, nil)
	refresh.expiry--
	check(refresh, errV3Association)
	unavailable := v3Operation{kind: v3Refused, v3Tuple: assoc.current.v3Tuple, reason: 4}
	check(unavailable, nil)
	unavailable.reason = 8
	check(unavailable, nil)
	assoc.current = cases[6].op
	check(cases[11].op, nil)
	check(unavailable, errV3Association)
	check(matched, nil)
	assoc.match, assoc.peer = matched.match, matched.peer
	check(matched, nil)
	dup = matched
	dup.match.value[0]++
	check(dup, errV3Association)
	dup = matched
	dup.peer = netip.MustParseAddrPort("192.0.2.3:2003")
	check(dup, errV3Association)
	check(cases[9].op, nil)
	ack := cases[9].op
	ack.operation++
	check(ack, errV3Association)
	assoc.current = reg
	check(issue, errV3Association)

	dial := cases[1].op
	assoc = v3Association{addresses: policy, self: clientAddrV3, register: dial, current: dial, channel: id}
	matched.role = v3Dial
	check(matched, errV3Association)
	matched.expiry = dial.expiry
	check(matched, nil)
	matched.instance.value[0]++
	check(matched, errV3Association)
	reuse := cases[2].op
	assoc = v3Association{addresses: policy, self: clientAddrV3, register: reuse, current: reuse, channel: id}
	check(cases[3].op, nil)
	check(cases[7].op, nil)
	_, err = assoc.check(id, raw, 2)
	a.ErrorIs(err, errV3Operation)
}

func TestV3RejectedBodyStillConsumesRecord(t *testing.T) {
	a := require.New(t)
	_, c, s := pairRecordsV3(t, capsV3())
	bad := []byte{v3Register}
	raw := sealV3(t, c, bad)
	body, err := s.open(serverRouteV3, raw)
	a.NoError(err)
	_, err = decodeOperationV3(body, v3C2S, 0)
	a.ErrorIs(err, errV3Operation)
	a.Equal(v3Usage{1, 1}, s.ch.rx)
	refusedV3(t, s, serverRouteV3, raw, errV3Replay)
	op := examplesV3()[0].op
	plain, err := op.encode(v3C2S, 0)
	a.NoError(err)
	openedV3(t, s, sealV3(t, c, plain), plain)
}

func TestV3OperationRedaction(t *testing.T) {
	a := require.New(t)
	for _, tc := range examplesV3() {
		o := tc.op
		for _, v := range []any{o.rid, o.ref, o.instance, o.match, o,
			v3Association{register: o, current: o}} {
			for _, format := range []string{"%v", "%+v", "%#v", "%x", "%s"} {
				a.Equal("[redacted]", fmt.Sprintf(format, v))
			}
			b, err := json.Marshal(v)
			a.NoError(err)
			a.Equal(`"[redacted]"`, string(b))
			a.Equal("[redacted]", slog.AnyValue(v).Resolve().String())
		}
	}
}
