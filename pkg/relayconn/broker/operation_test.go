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

func TestMatchedComponents(t *testing.T) {
	a := require.New(t)
	raw, err := os.ReadFile(vectorDir + "components.json")
	a.NoError(err)
	var cases vectors[struct {
		ID       string         `json:"id"`
		Input    jsontext.Value `json:"input"`
		Expected jsontext.Value `json:"expected"`
	}]
	a.NoError(json.Unmarshal(raw, &cases))
	a.Equal(vectorFormat, cases.Format)
	var sides [2]operation
	for _, v := range cases.Cases {
		if v.ID != "broker.listener" && v.ID != "broker.dialer" {
			continue
		}
		var in, expected map[string]string
		a.NoError(json.Unmarshal(v.Input, &in))
		a.NoError(json.Unmarshal(v.Expected, &expected))
		field := func(k string, size int) []byte {
			t.Helper()
			b := decodeHex(t, in[k+"_hex"])
			a.Len(b, size)
			return b
		}
		num := func(k string) uint64 {
			n, err := strconv.ParseUint(in[k], 10, 64)
			a.NoError(err)
			return n
		}
		op := operation{
			kind: opMatched, opTuple: opTuple{num("create"), num("number"), num("operation")},
			ref: registrationRef{value: [16]byte(field("ref", 16))}, match: matchID{value: [16]byte(field("match", 16))}, role: field("role", 1)[0],
			self: readAddress(field("self", 6)), peer: readAddress(field("peer", 6)),
			instance: instanceID{value: [16]byte(field("instance", 16))}, expiry: num("effective_expiry_s"),
		}
		want := decodeHex(t, expected["matched_hex"])
		a.Len(want, 94)
		wire, err := op.encode(s2C, useOnce)
		a.NoError(err)
		a.Equal(want, wire)
		got, err := decodeOperation(want, s2C, useOnce)
		a.NoError(err)
		a.Equal(op, got)
		if v.ID == "broker.listener" {
			a.EqualValues(roleListen, got.role)
		} else {
			a.EqualValues(roleDial, got.role)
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

type operationCase struct {
	name     string
	op       operation
	dir, use byte
	length   int
}

func examples() []operationCase {
	ref, instance, match := registrationRef{value: [16]byte{1}}, instanceID{value: [16]byte{2}}, matchID{value: [16]byte{3}}
	rid := routingID{value: [32]byte{4}}
	one, two, three := opTuple{1, 1, 1}, opTuple{1, 2, 2}, opTuple{1, 3, 3}
	listen := operation{kind: opRegister, opTuple: one, rid: rid, role: roleListen, use: useOnce, created: 1800000000, expiry: 1800000600}
	dial := listen
	dial.role, dial.instance = roleDial, instance
	reuse := operation{kind: opRegister, opTuple: one, rid: rid, role: roleListen, use: useReusable}
	registered := operation{kind: opRegistered, opTuple: one, ref: ref, self: clientAddr, lease: 60}
	issue := registered
	issue.instance, issue.expiry = instance, dial.expiry
	matched := operation{kind: opMatched, opTuple: one, ref: ref, match: match, role: roleListen, self: clientAddr, peer: otherAddr}
	redeem := matched
	redeem.instance, redeem.expiry = instance, dial.expiry
	return []operationCase{
		{"listen", listen, 1, 1, 75},
		{"dial", dial, 1, 1, 91},
		{"reusable", reuse, 1, 2, 59},
		{"registered", registered, 2, 2, 51},
		{"issue", issue, 2, 1, 75},
		{"refresh", operation{kind: opRefresh, opTuple: two, ref: ref}, 1, 2, 41},
		{"withdraw", operation{kind: opWithdraw, opTuple: three, ref: ref}, 1, 2, 41},
		{"matched", matched, 2, 2, 70},
		{"redeem", redeem, 2, 1, 94},
		{"ack", operation{kind: opAck, opTuple: one, ref: ref, match: match}, 1, 2, 57},
		{"refused", operation{kind: opRefused, opTuple: one, reason: unknown}, 2, 2, 26},
		{"withdrawn", operation{kind: opWithdrawn, opTuple: three, ref: ref}, 2, 2, 41},
	}
}

// RFC011 §3.2 and RFC006 §12.2 describe what a passive observer
// can infer from protected datagrams, including the shared channel.
func TestRegistrationVisibility(t *testing.T) {
	_, client, service := pairRecords(t, testLimits())
	for i, tc := range []struct {
		name                          string
		role, use                     byte
		register, registered, matched int
	}{
		{"reusable listen", roleListen, useReusable, 105, 97, 116},
		{"reusable dial", roleDial, useReusable, 105, 97, 116},
		{"one-time listen", roleListen, useOnce, 121, 121, 140},
		{"one-time dial", roleDial, useOnce, 137, 121, 140},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			id := uint64(i + 1)
			tuple := opTuple{id, 1, id}
			rid := routingID{value: [32]byte{byte(id)}}
			ref := registrationRef{value: [16]byte{byte(id)}}
			join := operation{kind: opRegister, opTuple: tuple, role: tc.role, use: tc.use, rid: rid}
			grant := operation{kind: opRegistered, opTuple: tuple, ref: ref, self: clientAddr, lease: 60}
			match := operation{kind: opMatched, opTuple: tuple, role: tc.role, ref: ref,
				self: clientAddr, peer: otherAddr, match: matchID{value: [16]byte{byte(id + 4)}}}
			if tc.use == useOnce {
				join.created, join.expiry = 1800000000, 1800000600
				grant.instance = instanceID{value: [16]byte{byte(id + 8)}}
				grant.expiry = join.expiry
				match.instance, match.expiry = grant.instance, grant.expiry
				if tc.role == roleDial {
					join.instance = grant.instance
				}
			}
			check := func(op operation, direction byte, size int) {
				t.Helper()
				from, to := client, service
				if direction == s2C {
					from, to = to, from
				}
				body, err := op.encode(direction, tc.use)
				a.NoError(err)
				packet := seal(t, from, body)
				a.Len(packet, size)
				a.Equal(client.ch.id[:], packet[6:22])
				for _, field := range [][]byte{rid.value[:], ref.value[:], match.match.value[:], grant.instance.value[:]} {
					a.False(bytes.Contains(packet, field), "clear registration identifier")
				}
				opened(t, to, packet, body)
			}
			check(join, c2S, tc.register)
			check(grant, s2C, tc.registered)
			check(match, s2C, tc.matched)
		})
	}
}

func TestOperationLengths(t *testing.T) {
	for _, tc := range examples() {
		t.Run(tc.name, func(t *testing.T) {
			a := require.New(t)
			raw, err := tc.op.encode(tc.dir, tc.use)
			a.NoError(err)
			a.Len(raw, tc.length)
			got, err := decodeOperation(raw, tc.dir, tc.use)
			a.NoError(err)
			a.Equal(tc.op, got)
			a.Equal("[redacted]", fmt.Sprintf("%#v", got))
			b, err := json.Marshal(got)
			a.NoError(err)
			a.Equal(`"[redacted]"`, string(b))
			reject := func(b []byte, dir, use byte) {
				t.Helper()
				got, err := decodeOperation(b, dir, use)
				a.ErrorIs(err, errOperation)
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
			if tc.op.kind == opMatched || tc.op.kind == opRegistered || tc.op.kind == opRegister {
				reject(raw, tc.dir, 3-tc.use)
			}
			if tc.op.kind == opMatched || tc.op.kind == opRegistered {
				reject(raw, tc.dir, 0)
			}
			unused := tc.op
			if unused.kind == opRegister {
				unused.reason = 1
			} else {
				unused.rid.value[0] = 1
			}
			encoded, err := unused.encode(tc.dir, tc.use)
			a.ErrorIs(err, errOperation)
			a.Nil(encoded)
		})
	}
}

func TestOperationRejections(t *testing.T) {
	a := require.New(t)
	ops := examples()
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
		_, err = decodeOperation(raw, ex.dir, ex.use)
		a.ErrorIs(err, errOperation, "%s offset %d", ex.name, tc.off)
	}
	for _, tc := range ops {
		switch tc.op.kind {
		case opRegister, opMatched, opAck:
			tc.op.number = 2
		case opRefresh, opWithdraw, opWithdrawn:
			tc.op.number = 1
		default:
			continue
		}
		_, err := tc.op.encode(tc.dir, tc.use)
		a.ErrorIs(err, errOperation)
	}
	for _, expiry := range []uint64{1800000000, 1800086400, 1800086401, math.MaxUint64} {
		op := ops[0].op
		op.expiry = expiry
		_, err := op.encode(1, 1)
		if expiry == 1800086400 {
			a.NoError(err)
		} else {
			a.ErrorIs(err, errOperation)
		}
	}
	op := ops[7].op
	for _, peer := range []netip.AddrPort{clientAddr, {}, netip.MustParseAddrPort("[::1]:3")} {
		op.peer = peer
		_, err := op.encode(2, 2)
		a.ErrorIs(err, errOperation)
	}
	op = ops[10].op
	for n := range 256 {
		op.reason = byte(n)
		raw, err := op.encode(2, 2)
		if n >= 1 && n <= 8 {
			a.NoError(err)
			a.Equal(byte(n), raw[25])
		} else {
			a.ErrorIs(err, errOperation)
		}
	}
}

func FuzzOperation(f *testing.F) {
	for _, tc := range examples() {
		raw, err := tc.op.encode(tc.dir, tc.use)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw, tc.dir, tc.use)
	}
	f.Add([]byte{}, byte(1), byte(0))
	f.Fuzz(func(t *testing.T, raw []byte, dir, use byte) {
		o, err := decodeOperation(raw, dir, use)
		if err != nil {
			if o != (operation{}) {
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

func TestAssociation(t *testing.T) {
	a := require.New(t)
	cases := examples()
	id := wireID{1}
	reg, issue, matched := cases[0].op, cases[4].op, cases[8].op
	policy, err := (addressConfig{}).bind(serverAddr, nil)
	a.NoError(err)
	assoc := association{addresses: policy, self: clientAddr, register: reg, current: reg, channel: id}
	check := func(o operation, want error) {
		t.Helper()
		dir := byte(s2C)
		if o.kind == opAck {
			dir = c2S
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
	check(dup, errAssociation)
	dup.expiry = reg.expiry + 1
	check(dup, errAssociation)
	// Once a creation result is known, every carried field must match it.
	assoc.ref, assoc.instance, assoc.expiry = issue.ref, issue.instance, issue.expiry
	raw, err := matched.encode(2, 1)
	a.NoError(err)
	_, err = assoc.check(wireID{2}, raw, 2)
	a.ErrorIs(err, errAssociation)
	for _, change := range []func(*operation){
		func(o *operation) { o.create++ },
		func(o *operation) { o.operation++ },
		func(o *operation) { o.self, o.peer = o.peer, o.self },
		func(o *operation) { o.role = roleDial },
		func(o *operation) { o.ref.value[0]++ },
		func(o *operation) { o.instance.value[0]++ },
		func(o *operation) { o.expiry-- },
	} {
		bad := matched
		change(&bad)
		check(bad, errAssociation)
	}
	assoc.current = cases[5].op
	check(matched, nil)
	check(issue, errAssociation)
	refresh := issue
	refresh.opTuple = assoc.current.opTuple
	check(refresh, nil)
	refresh.expiry--
	check(refresh, errAssociation)
	unavailable := operation{kind: opRefused, opTuple: assoc.current.opTuple, reason: 4}
	check(unavailable, nil)
	unavailable.reason = 8
	check(unavailable, nil)
	assoc.current = cases[6].op
	check(cases[11].op, nil)
	check(unavailable, errAssociation)
	check(matched, nil)
	assoc.match, assoc.peer = matched.match, matched.peer
	check(matched, nil)
	dup = matched
	dup.match.value[0]++
	check(dup, errAssociation)
	dup = matched
	dup.peer = netip.MustParseAddrPort("192.0.2.3:2003")
	check(dup, errAssociation)
	check(cases[9].op, nil)
	ack := cases[9].op
	ack.operation++
	check(ack, errAssociation)
	assoc.current = reg
	check(issue, errAssociation)

	dial := cases[1].op
	assoc = association{addresses: policy, self: clientAddr, register: dial, current: dial, channel: id}
	matched.role = roleDial
	check(matched, errAssociation)
	matched.expiry = dial.expiry
	check(matched, nil)
	matched.instance.value[0]++
	check(matched, errAssociation)
	reuse := cases[2].op
	assoc = association{addresses: policy, self: clientAddr, register: reuse, current: reuse, channel: id}
	check(cases[3].op, nil)
	check(cases[7].op, nil)
	_, err = assoc.check(id, raw, 2)
	a.ErrorIs(err, errOperation)
}

func TestRejectedBodyStillConsumesRecord(t *testing.T) {
	a := require.New(t)
	_, c, s := pairRecords(t, testLimits())
	bad := []byte{opRegister}
	raw := seal(t, c, bad)
	body, err := s.open(serverRoute, raw)
	a.NoError(err)
	_, err = decodeOperation(body, c2S, 0)
	a.ErrorIs(err, errOperation)
	a.Equal(usage{1, 1}, s.ch.rx)
	requireRefusal(t, s, serverRoute, raw, errReplay)
	op := examples()[0].op
	plain, err := op.encode(c2S, 0)
	a.NoError(err)
	opened(t, s, seal(t, c, plain), plain)
}

func TestOperationRedaction(t *testing.T) {
	a := require.New(t)
	for _, tc := range examples() {
		o := tc.op
		for _, v := range []any{o.rid, o.ref, o.instance, o.match, o,
			association{register: o, current: o}} {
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
