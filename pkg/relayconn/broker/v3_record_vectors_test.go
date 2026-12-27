package broker

import (
	"encoding/hex"
	"encoding/json/v2"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func dialRouteV3() v3Route {
	return v3Route{local: netip.MustParseAddrPort("192.0.2.2:2002"), remote: serverAddrV3, socket: 3}
}

type v3RecordGroup struct {
	ID      string           `json:"id"`
	Setup   string           `json:"setup_source"`
	Dial    *v3SetupVector   `json:"dial_setup,omitempty"`
	Records []v3RecordVector `json:"records"`
}

type v3RecordVector struct {
	Name      string            `json:"name"`
	Direction byte              `json:"direction"`
	Use       byte              `json:"registration_use"`
	Input     map[string]string `json:"input"`
	Expected  struct {
		Sequence uint64 `json:"sequence"`
		Plain    string `json:"operation_hex"`
		AD       string `json:"ad_hex"`
		Nonce    string `json:"nonce_hex"`
		Wire     string `json:"record_hex"`
	} `json:"expected"`
	Reject []v3Rejection `json:"reject"`
}

// Share the RFC010 examples without handling the original routing
// token in the operation codec. Only the derived RID is carried.
func routeIDsV3(t testing.TB) (v3RID, v3RID, v3RID) {
	t.Helper()
	a := require.New(t)
	b, err := os.ReadFile(v3VectorDir + "peer-routing.json")
	a.NoError(err)
	var routes v3Vectors[struct {
		ID       string `json:"id"`
		Expected struct {
			Invitation string `json:"invitation_rid_hex"`
			Routes     struct {
				Paired struct {
					Listeners []struct {
						RID string `json:"rid_hex"`
					} `json:"listeners"`
				} `json:"paired"`
			} `json:"routes"`
		} `json:"expected"`
	}]
	a.NoError(json.Unmarshal(b, &routes))
	a.Equal(v3VectorFormat, routes.Format)
	var once, lo, hi v3RID
	for _, r := range routes.Cases {
		switch r.ID {
		case "routing.one-time":
			once = v3RID{value: [32]byte(hexV3(t, r.Expected.Invitation))}
		case "routing.pair.establish-lo":
			p := r.Expected.Routes.Paired.Listeners
			a.Len(p, 2)
			lo, hi = v3RID{value: [32]byte(hexV3(t, p[0].RID))}, v3RID{value: [32]byte(hexV3(t, p[1].RID))}
		}
	}
	a.NotZero(once)
	a.NotZero(lo)
	a.NotZero(hi)
	return once, lo, hi
}

func conversationV3(t testing.TB, dial bool) []operationV3 {
	t.Helper()
	once, lo, hi := routeIDsV3(t)
	primary, other := clientAddrV3, dialRouteV3().local
	ref := v3Ref{value: [16]byte{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30}}
	issue := v3Ref{value: [16]byte{0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50}}
	instance := v3Instance{value: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}}
	match := v3Match{value: [16]byte{0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70}}
	const created = 1800000059
	const expiry = 1800000359
	one, two, three := v3Tuple{1, 1, 1}, v3Tuple{1, 2, 2}, v3Tuple{1, 3, 3}
	four, five := v3Tuple{2, 1, 4}, v3Tuple{3, 1, 5}
	if dial {
		issue.value[0] = 0x51
		return []operationV3{
			{"join", v3Operation{kind: v3Register, v3Tuple: one, rid: once, role: v3Dial, use: v3Once, created: created, expiry: expiry, instance: instance}, 1, 1, 91},
			{"matched-first", v3Operation{kind: v3Matched, v3Tuple: one, ref: issue, match: match, role: v3Dial, self: other, peer: primary, instance: instance, expiry: expiry}, 2, 1, 94},
			{"ack", v3Operation{kind: v3Ack, v3Tuple: one, ref: issue, match: match}, 1, 1, 57},
		}
	}
	register := v3Operation{kind: v3Register, v3Tuple: one, rid: lo, role: v3Listen, use: v3Reuse}
	registered := v3Operation{kind: v3Registered, v3Tuple: one, ref: ref, self: primary, lease: 60}
	matched := v3Operation{kind: v3Matched, v3Tuple: five, ref: issue, match: match, role: v3Listen, self: primary, peer: other, instance: instance, expiry: expiry}
	ack := v3Operation{kind: v3Ack, v3Tuple: five, ref: issue, match: match}
	return []operationV3{
		{"listen", register, 1, 2, 59},
		{"registered", registered, 2, 2, 51},
		{"listen-retry", register, 1, 2, 59},
		{"registered-retry", registered, 2, 2, 51},
		{"refresh", v3Operation{kind: v3Refresh, v3Tuple: two, ref: ref}, 1, 2, 41},
		{"refreshed", v3Operation{kind: v3Registered, v3Tuple: two, ref: ref, self: primary, lease: 60}, 2, 2, 51},
		{"withdraw", v3Operation{kind: v3Withdraw, v3Tuple: three, ref: ref}, 1, 2, 41},
		{"withdrawn", v3Operation{kind: v3Withdrawn, v3Tuple: three, ref: ref}, 2, 2, 41},
		{"other-route", v3Operation{kind: v3Register, v3Tuple: four, rid: hi, role: v3Listen, use: v3Reuse}, 1, 2, 59},
		{"refused", v3Operation{kind: v3Refused, v3Tuple: four, reason: 6}, 2, 2, 26},
		{"create", v3Operation{kind: v3Register, v3Tuple: five, rid: once, role: v3Listen, use: v3Once, created: created, expiry: created + 600}, 1, 1, 75},
		{"accepted", v3Operation{kind: v3Registered, v3Tuple: five, ref: issue, self: primary, lease: 60, instance: instance, expiry: expiry}, 2, 1, 75},
		{"matched", matched, 2, 1, 94},
		{"ack-lost", ack, 1, 1, 57},
		{"matched-retry", matched, 2, 1, 94},
		{"ack-retry", ack, 1, 1, 57},
	}
}

func operationInputV3(o v3Operation) map[string]string {
	v := map[string]string{}
	for label, n := range map[string]uint64{
		"kind": uint64(o.kind), "create": o.create, "number": o.number, "operation": o.operation,
		"created_s": o.created, "expiry_s": o.expiry, "lease_s": uint64(o.lease),
		"role": uint64(o.role), "use": uint64(o.use), "reason": uint64(o.reason),
	} {
		if n != 0 {
			v[label] = strconv.FormatUint(n, 10)
		}
	}
	if o.ref != (v3Ref{}) {
		v["ref_hex"] = hex.EncodeToString(o.ref.value[:])
	}
	if o.rid != (v3RID{}) {
		v["rid_hex"] = hex.EncodeToString(o.rid.value[:])
	}
	if o.match != (v3Match{}) {
		v["match_hex"] = hex.EncodeToString(o.match.value[:])
	}
	if o.instance != (v3Instance{}) {
		v["instance_hex"] = hex.EncodeToString(o.instance.value[:])
	}
	if o.self.IsValid() {
		v["self"] = o.self.String()
	}
	if o.peer.IsValid() {
		v["peer"] = o.peer.String()
	}
	return v
}

// Bind both test roles to a single previously verified recording.
// The full setup replay checks hs before this second, isolated use.
func (v v3SetupVector) records(t testing.TB) (v3Records, v3Records) {
	t.Helper()
	a := require.New(t)
	x := v.start(t)
	x.toClientHello(t)
	h := x.c.state.in.challenge
	hs := v.raw(t, "hs")
	defer clear(hs)
	s := v.raw(t, "broker_hello")
	p, err := h.provisional(hs, x.c.state.client, s)
	a.NoError(err)
	flight, err := h.fragments(v3Server, s)
	a.NoError(err)
	out, err := deliverV3(t, x.c, flight)
	a.NoError(err)
	x.s.state.pending = p
	x.s.state.setFlight(v3Confirm, flight)
	x.f = out.wire[0]
	x.issueReady(t)
	a.Equal(v.raw(t, "ready"), x.ready)
	_, err = x.c.feed(x.c.state.route, x.ready)
	a.NoError(err)
	c, err := takeRecordsV3(x.c)
	a.NoError(err)
	b, err := takeRecordsV3(x.s)
	a.NoError(err)
	t.Cleanup(c.close)
	t.Cleanup(b.close)
	return c, b
}

func recordStepsV3(t testing.TB, v v3SetupVector, dial bool, want []v3RecordVector) []v3RecordVector {
	t.Helper()
	a := require.New(t)
	client, server := v.records(t)
	var records []v3RecordVector
	steps := conversationV3(t, dial)
	if want != nil {
		a.Len(want, len(steps))
	}
	var registration *v3Registration
	deliveries := 0
	for i, tc := range steps {
		if tc.op.kind == v3Register && tc.use == v3Once {
			registration = timingV3(t, client.ch, client.ch.clock.Now(), tc.op, time.Time{})
		}
		src, dst := client, server
		if tc.dir == 2 {
			src, dst = server, client
		}
		plain, err := tc.op.encode(tc.dir, tc.use)
		a.NoError(err)
		a.Len(plain, tc.length)
		if want != nil {
			a.Equal(want[i].Input, operationInputV3(tc.op))
			a.Equal(want[i].Expected.Plain, hex.EncodeToString(plain))
		}
		wire := sealV3(t, src, plain)
		a.Len(wire, 46+tc.length)
		n := src.ch.tx.records
		dir, marker := src.ch.material(true)
		a.Equal(tc.dir, marker)
		nonce := nonceV3(dir, n)
		ad := recordADV3(wire[:30], marker, &src.ch.keys.final)
		rec := v3RecordVector{Name: tc.name, Direction: tc.dir, Use: tc.use, Input: operationInputV3(tc.op)}
		e := &rec.Expected
		e.Sequence = n
		e.Plain = hex.EncodeToString(plain)
		e.AD = hex.EncodeToString(ad)
		e.Nonce = hex.EncodeToString(nonce[:])
		e.Wire = hex.EncodeToString(wire)
		rec.Reject = []v3Rejection{
			{"record", len(wire) - 1, 1, "tag", false},
			{"operation", 0, 0x80, "operation", false},
		}
		if want != nil {
			a.Equal(want[i], rec)
			wire = hexV3(t, want[i].Expected.Wire)
			plain = hexV3(t, want[i].Expected.Plain)
		}
		for _, negative := range rec.Reject {
			if negative.Packet == "record" {
				bad := hexV3(t, e.Wire)
				bad[negative.Offset] ^= negative.Xor
				refusedV3(t, dst, dst.ch.route, bad, errV3Tag)
			} else {
				bad := hexV3(t, e.Plain)
				bad[negative.Offset] ^= negative.Xor
				_, err := decodeOperationV3(bad, tc.dir, tc.use)
				a.ErrorIs(err, errV3Operation)
			}
		}
		if tc.use == v3Once && tc.dir == v3S2C {
			result, err := dst.openReply(dst.ch.route, wire, &registration.assoc)
			a.NoError(err)
			a.Equal(tc.op, result)
			at := dst.ch.clock.Now()
			switch result.kind {
			case v3Registered:
				a.NoError(registration.registered(at, dst.ch.id, result, 0))
			case v3Matched:
				got, err := registration.matched(at, dst.ch.id, result)
				if deliveries == 0 {
					a.NoError(err)
					a.Equal(at, got.accepted)
					deliveries++
				} else {
					a.ErrorIs(err, errV3Closed)
					a.Zero(got)
				}
			}
		} else {
			openedV3(t, dst, wire, plain)
		}
		got, err := decodeOperationV3(plain, tc.dir, tc.use)
		a.NoError(err)
		a.Equal(tc.op, got)
		refusedV3(t, dst, dst.ch.route, wire, errV3Replay)
		records = append(records, rec)
	}
	a.Equal(1, deliveries)
	a.Equal(client.ch.tx, server.ch.rx)
	a.Equal(client.ch.rx, server.ch.tx)
	return records
}

func TestV3RecordVectors(t *testing.T) {
	a := require.New(t)
	setup := loadV3[v3SetupVector](t, "setup", nil)[0]
	setup.replay(t, false)
	groups := loadV3(t, "records", func() []v3RecordGroup {
		d := deploymentV3(t)
		x := testSetupV3(t, d, v3Approval{route: dialRouteV3(), pin: d.Identity()})
		// Same deployment and UTC epoch. Only the synthetic broker's
		// cookie secret is shared across these two setup reservations.
		epoch := x.now.Now().Unix() / 60
		x.cookies.keys[epoch%2] = v3CookieKey{epoch: epoch, born: x.now.Now(),
			secret: [32]byte(hexV3(t, setup.Input.CookieKey))}
		dial := freezeSetupV3(t, x, "broker.setup.dialer")
		return []v3RecordGroup{
			{ID: "broker.records.listener", Setup: setup.ID, Records: recordStepsV3(t, setup, false, nil)},
			{ID: "broker.records.dialer", Setup: dial.ID, Dial: &dial, Records: recordStepsV3(t, dial, true, nil)},
		}
	})
	a.Len(groups, 2)
	l, d := groups[0], groups[1]
	a.Equal("broker.records.listener", l.ID)
	a.Equal("broker.records.dialer", d.ID)
	a.Equal("broker.setup", l.Setup)
	a.Equal("broker.setup.dialer", d.Setup)
	a.Nil(l.Dial)
	a.NotNil(d.Dial)
	a.Equal(d.Setup, d.Dial.ID)
	a.NotEqual(setup.Input.Observed, d.Dial.Input.Observed)
	a.NotEqual(setup.Input.Attempt, d.Dial.Input.Attempt)
	a.NotEqual(setup.Input.Channel, d.Dial.Input.Channel)
	a.NotEqual(setup.Input.Private, d.Dial.Input.Private)
	a.Equal(setup.Input.CookieKey, d.Dial.Input.CookieKey)
	d.Dial.replay(t, false)
	a.Equal(rejectSetupV3(), d.Dial.Reject)
	for _, tc := range d.Dial.Reject {
		d.Dial.reject(t, tc)
	}
	recordStepsV3(t, setup, false, l.Records)
	recordStepsV3(t, *d.Dial, true, d.Records)
	a.Len(l.Records, 16)
	a.Len(d.Records, 3)
	for _, pair := range [][2]int{{0, 2}, {1, 3}, {12, 14}, {13, 15}} {
		first, next := l.Records[pair[0]].Expected, l.Records[pair[1]].Expected
		a.Equal(first.Plain, next.Plain)
		a.Less(first.Sequence, next.Sequence)
		a.NotEqual(first.Nonce, next.Nonce)
		a.NotEqual(first.Wire, next.Wire)
	}
	left, right := l.Records[12].Input, d.Records[1].Input
	a.Equal(left["self"], right["peer"])
	a.Equal(left["peer"], right["self"])
	a.Equal(left["match_hex"], right["match_hex"])
	a.Equal(left["instance_hex"], right["instance_hex"])
	a.Equal(left["expiry_s"], right["expiry_s"])
	a.NotEqual(left["ref_hex"], right["ref_hex"])
}
